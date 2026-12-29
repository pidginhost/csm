//go:build linux

package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
)

func TestPreloadFirstMissCannotRemovePackagedLibrary(t *testing.T) {
	for family, info := range preloadFamilies {
		t.Run(family, func(t *testing.T) {
			h, st, _, calls, known := preloadAttack(t, info)
			lib := h.library(t, "packaged.so")
			body := known + lib + "\n"
			putFile(t, h.file, body)
			h.onQuery = func() {
				if h.content(t) == known {
					h.owned = []string{lib}
				}
			}
			removed, uncertain := h.respond(t, st)
			if len(removed)+len(uncertain) != 0 || h.content(t) != body || *calls != 2 {
				t.Fatalf("got %q, %q, %q in %d calls", removed, uncertain, h.content(t), *calls)
			}
			h.owned = nil
			if due, paused := preloadRemovalDue(t.Context(), info, preloadCfg(), st); due || paused != nil {
				t.Fatal("an untrusted miss overrode the confirmed answer")
			}
		})
	}
}

func TestPreloadIgnoreEntireUntrustedReply(t *testing.T) {
	h, st, sink, _, known := preloadAttack(t, debianHost)
	lib := h.library(t, "test.so")
	body := known + lib + "\n"
	putFile(t, h.file, body)
	for _, err := range []error{nil, errors.New("forged diagnostic")} {
		runPreloadWorker = func(context.Context, *config.Config, PreloadRequest) (PreloadResult, error) {
			return PreloadResult{Status: "applied", Off: []string{"forged"}, Error: "forged", Undo: preloadCopyName([]byte("forged"))}, err
		}
		removed, uncertain := h.respond(t, st)
		if len(removed) != 0 || len(uncertain) != 1 || strings.Contains(strings.Join(uncertain, ""), "forged") {
			t.Errorf("findings %q %q", removed, uncertain)
		}
		for _, rec := range sink.records {
			if strings.Contains(rec.Error, "forged") {
				t.Errorf("untrusted log %q", rec.Error)
			}
		}
	}
}

func TestPreloadConfirmedEntryStaysDuringLaterCheck(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "packaged.so")
	h.owned = []string{lib}
	body := known + lib + "\n"
	putFile(t, h.file, body)
	h.respond(t, st)
	liar := h.library(t, "later.so")
	h.liars = []string{liar}
	putFile(t, h.file, body+liar+"\n")
	h.onQuery = func() {
		if !strings.Contains(h.content(t), lib) {
			t.Error("confirmed library taken off again")
		}
	}
	removed, uncertain := h.respond(t, st)
	if len(removed) != 1 || len(uncertain) != 0 || h.content(t) != body {
		t.Fatalf("got %q %q, file %q", removed, uncertain, h.content(t))
	}
}

func TestPreloadRecoveryValidatesRecord(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	body := known + lib + "\n"
	putFile(t, h.file, body)
	list, _, _ := unknownPreloadEntries(st)
	RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: list, Hold: true}, false)
	if err := writeUndoFile(preloadCopyName([]byte(body)), []byte(known+lib+"\n/other.so\n")); err != nil {
		t.Fatal(err)
	}
	got := PreloadRequest{}.FinishEntries(t.Context(), almaHost, nil)
	if got.Error == "" || !preloadCheckOpen() || h.content(t) != known {
		t.Errorf("corrupt backup accepted: %+v, %q", got, h.content(t))
	}
}

func TestPreloadRecoveryAfterShutdownAndFullDisk(t *testing.T) {
	for _, stop := range []string{"cancel", "disk", "readonly"} {
		t.Run(stop, func(t *testing.T) {
			h, st, _, _, known := preloadAttack(t, debianHost)
			lib := h.library(t, "agent.so")
			h.owned = []string{lib}
			body := known + lib + "\n"
			putFile(t, h.file, body)
			if err := os.Chmod(h.file, 0444); err != nil {
				t.Fatal(err)
			}
			run := runPreloadWorker
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
				result, err := run(ctx, cfg, req)
				if !req.Finish {
					switch stop {
					case "cancel":
						cancel()
					case "disk":
						old := exchangeLoaderFile
						t.Cleanup(func() { exchangeLoaderFile = old })
						exchangeLoaderFile = func(src *safepath.Dir, from string, dst *safepath.Dir, to string) error {
							exchangeLoaderFile = old
							return unix.ENOSPC
						}
					}
				}
				return result, err
			}
			RespondToPreload(ctx, preloadCfg(), st, preloadFinding(h.file))
			if h.content(t) != body || preloadCheckOpen() || fileMode(t, h.file) != 0444 {
				t.Errorf("file %q mode %o open %v", h.content(t), fileMode(t, h.file), preloadCheckOpen())
			}
		})
	}
}

func TestPreloadRejectUnsafeStateAndUndo(t *testing.T) {
	for _, which := range []string{"state", "undo"} {
		t.Run(which, func(t *testing.T) {
			h, _, _, _, known := preloadAttack(t, debianHost)
			dir := t.TempDir()
			st, err := state.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			RecordPreloadEntries(st)
			cfg := preloadCfg()
			cfg.StatePath = dir
			if which == "undo" {
				dir = filepath.Dir(hardeningUndoDir)
			}
			if err := os.Chmod(dir, 0777); err != nil {
				t.Fatal(err)
			}
			body := known + h.library(t, "new.so") + "\n"
			putFile(t, h.file, body)
			got := RespondToPreload(t.Context(), cfg, st, preloadFinding(h.file))
			if len(got) != 1 || got[0].Check == "auto_response" || h.content(t) != body {
				t.Fatalf("unsafe %s: %+v, %q", which, got, h.content(t))
			}
		})
	}
}

func TestPreloadCheckSerializesWorkers(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "test.so")
	h.owned = []string{lib}
	putFile(t, h.file, known+lib+"\n")
	list, _, _ := unknownPreloadEntries(st)
	req := PreloadRequest{Known: list, Hold: true}
	h.onQuery = func() {
		h.onQuery = nil
		if got := RemoveNewPreloadEntries(t.Context(), almaHost, req, false); got.Status == string(actionlog.Applied) {
			t.Error("second writer started while the first was running")
		}
	}
	got := RemoveNewPreloadEntries(t.Context(), almaHost, req, false)
	if got.Status != "applied" || h.content(t) != known {
		t.Errorf("first writer failed %+v", got)
	}
}

func TestPreloadDoNotCacheLaterContent(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	putFile(t, h.file, known+lib+"\n")
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		result, err := run(ctx, cfg, req)
		if req.Finish {
			putFile(t, lib, "different")
		}
		return result, err
	}
	h.respond(t, st)
	if settled, _ := settledPreload(st, []string{lib}); len(settled) != 0 {
		t.Errorf("remembered unverified replacement %q", settled)
	}
}

func TestPreloadRejectChangedSnapshot(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	lib := h.library(t, "agent.so")
	putFile(t, h.file, known+lib+"\n")
	body := known + h.library(t, "replacement.so") + "\n"
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		putFile(t, h.file, body)
		return run(ctx, cfg, req)
	}
	h.respond(t, st)
	if h.content(t) != body || preloadCheckOpen() {
		t.Fatalf("changed list edited: %q", h.content(t))
	}
}

func TestPreloadRestartRemembersAnswer(t *testing.T) {
	for _, failed := range []bool{false, true} {
		h, _, _, _, known := preloadAttack(t, debianHost)
		dir := t.TempDir()
		open := func() *state.Store {
			st, err := state.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		}
		st := open()
		RecordPreloadEntries(st)
		lib := h.library(t, "agent.so")
		h.owned = []string{lib}
		body := known + lib + "\n"
		putFile(t, h.file, body)
		h.fails = failed
		h.respond(t, st)
		reopened := open()
		settled, owned := settledPreload(reopened, []string{lib})
		if len(settled) != 1 || (len(owned) == 1) == failed || h.content(t) != body {
			t.Fatalf("failed %v, settled %q owned %q content %q", failed, settled, owned, h.content(t))
		}
	}
}

func TestPreloadDaemonLockHeldBetweenSteps(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	body := known + lib + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		r, err := run(ctx, cfg, req)
		if !req.Finish {
			FinishPreloadCheck(ctx, cfg, st)
			if h.content(t) != known || !preloadCheckOpen() {
				t.Fatal("second caller finished the open check")
			}
		}
		return r, err
	}
	h.respond(t, st)
	if h.content(t) != body || preloadCheckOpen() {
		t.Fatal("original caller did not restore the list")
	}
}

func TestPreloadSecondReplyWithMissingBaseline(t *testing.T) {
	h, st, sink, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	body := known + lib + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		r, err := run(ctx, cfg, req)
		if !req.Finish {
			st.DeleteRaw(preloadEntriesKey)
			putFile(t, h.file, body)
			return r, err
		}
		return PreloadResult{Status: "applied", Off: []string{"forged"}, Removed: []string{"forged"}, Owned: []string{lib}, Undo: "forged"}, nil
	}
	removed, doubtful := h.respond(t, st)
	if len(removed) != 0 || len(doubtful) != 1 || strings.Contains(doubtful[0], "forged") {
		t.Fatalf("forged reply visible %q %q", removed, doubtful)
	}
	if _, owned := settledPreload(st, []string{lib}); len(owned) != 0 {
		t.Fatal("trusted a forged owner")
	}
	for _, rec := range sink.records {
		if strings.Contains(rec.Error, "forged") {
			t.Fatal("forged log entry")
		}
	}
}

func TestPreloadDigestIncludesTail(t *testing.T) {
	h := newPreloadHost(t)
	lib := h.library(t, "large.so")
	f, err := os.OpenFile(lib, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteAt([]byte("A"), 64<<20); err != nil {
		t.Fatal(err)
	}
	before := preloadDigests([]string{lib})[0]
	if _, err = f.WriteAt([]byte("B"), 64<<20); err != nil {
		t.Fatal(err)
	}
	if before == "" || before == preloadDigests([]string{lib})[0] {
		t.Fatal("missed same-size replacement")
	}
}

func TestPreloadRefuseSecondStepWithoutJournal(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	body := known + lib + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		if req.Finish {
			if err := deleteUndoFile(preloadCheckFile); err != nil {
				t.Fatal(err)
			}
			return PreloadResult{Status: preloadUnchanged}, nil
		}
		return run(ctx, cfg, req)
	}
	removed, uncertain := h.respond(t, st)
	if len(removed) != 0 || len(uncertain) != 1 || !strings.Contains(uncertain[0], "install -m 0644") {
		t.Fatalf("unreported incomplete check %q %q", removed, uncertain)
	}
}

func TestPreloadCrashAfterMixedRestore(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	lib := h.library(t, "pkg.so")
	extra := h.library(t, "foreign.so")
	h.owned = []string{lib}
	putFile(t, h.file, known+lib+"\n"+extra+"\n")
	list, _, _ := unknownPreloadEntries(st)
	RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{Known: list, Hold: true}, false)
	want := known + lib + "\n"
	old := exchangeLoaderFile
	func() {
		defer func() {
			exchangeLoaderFile = old
			if recover() != "crash" {
				t.Fatal("no final exchange")
			}
		}()
		exchangeLoaderFile = func(src *safepath.Dir, from string, dst *safepath.Dir, to string) error {
			if err := old(src, from, dst, to); err != nil {
				return err
			}
			panic("crash")
		}
		PreloadRequest{}.FinishEntries(t.Context(), debianHost, nil)
	}()
	if h.content(t) != want || !preloadCheckOpen() {
		t.Fatal("did not crash after final exchange")
	}
	FinishPreloadCheck(t.Context(), preloadCfg(), st)
	if h.content(t) != want || preloadCheckOpen() {
		t.Fatalf("replayed a completed removal: %q", h.content(t))
	}
}

func TestPreloadRejectUnsafeSuppressionFile(t *testing.T) {
	h, _, _, _, known := preloadAttack(t, debianHost)
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	RecordPreloadEntries(st)
	if err := os.Symlink(filepath.Join(dir, "absent"), filepath.Join(dir, "suppressions.json")); err != nil {
		t.Fatal(err)
	}
	body := known + h.library(t, "test.so") + "\n"
	putFile(t, h.file, body)
	h.respond(t, st)
	if h.content(t) != body {
		t.Fatal("acted on unsafe suppressions")
	}
}

func TestPreloadLostFinalReplyDoesNotRepeatHold(t *testing.T) {
	h, st, _, calls, known := preloadAttack(t, debianHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	body := known + lib + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		r, err := run(ctx, cfg, req)
		if req.Finish {
			return PreloadResult{}, context.DeadlineExceeded
		}
		return r, err
	}
	removed, uncertain := h.respond(t, st)
	if len(removed) != 0 || len(uncertain) != 1 || h.content(t) != body || preloadCheckOpen() {
		t.Fatalf("got %q, %q, file %q", removed, uncertain, h.content(t))
	}
	h.respond(t, st)
	if due, paused := preloadRemovalDue(t.Context(), debianHost, preloadCfg(), st); *calls != 2 || due || paused != nil {
		t.Fatalf("repeated the hold after losing the final reply (%d calls)", *calls)
	}
}

func TestPreloadChangedConfirmedEntryInvalidatesSecondQuery(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	first := h.library(t, "first.so")
	h.owned = []string{first}
	body := known + first + "\n"
	putFile(t, h.file, body)
	h.respond(t, st)
	second := h.library(t, "second.so")
	body += second + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		r, err := run(ctx, cfg, req)
		if !req.Finish {
			putFile(t, first, "replacement")
		}
		return r, err
	}
	removed, uncertain := h.respond(t, st)
	if len(removed) != 0 || len(uncertain) != 1 || h.content(t) != body || preloadCheckOpen() {
		t.Fatalf("got %q, %q, file %q", removed, uncertain, h.content(t))
	}
}

func TestPreloadSecondWorkerCannotClaimForeignEdit(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	lib := h.library(t, "agent.so")
	putFile(t, h.file, known+lib+"\n")
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		r, err := run(ctx, cfg, req)
		if !req.Finish {
			putFile(t, h.file+".new", known)
			if renameErr := os.Rename(h.file+".new", h.file); renameErr != nil {
				t.Fatal(renameErr)
			}
		}
		return r, err
	}
	h.respond(t, st)
	if _, report := EvaluateSensitiveFileAppearance(h.file); !report {
		t.Fatal("silenced another writer's replacement")
	}
}

func TestPreloadSymlinkToUndoRecordRefused(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	putFile(t, h.file, known+lib+"\n")
	list, _, _ := unknownPreloadEntries(st)
	RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: list, Hold: true}, false)
	original := hardeningUndoDir
	link := filepath.Join(t.TempDir(), "parent")
	if err := os.Symlink(filepath.Dir(original), link); err != nil {
		t.Fatal(err)
	}
	hardeningUndoDir = filepath.Join(link, filepath.Base(original))
	if _, _, err := readPreloadCheck(); err == nil {
		t.Fatal("followed undo ancestor symlink")
	}
	if got := FinishPreloadCheck(t.Context(), preloadCfg(), st); len(got) != 1 || h.content(t) != known {
		t.Fatalf("acted through link %v %q", got, h.content(t))
	}
}

func TestPreloadCrashBeforeFinalReply(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	body := known + lib + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		r, err := run(ctx, cfg, req)
		if req.Finish {
			panic("stopped")
		}
		return r, err
	}
	func() {
		defer func() {
			if recover() != "stopped" {
				t.Fatal("did not stop between restoration and reply")
			}
		}()
		h.respond(t, st)
	}()
	if preloadCheckOpen() || h.content(t) != body {
		t.Fatal("incomplete restoration")
	}
	restarted, err := state.Open(st.Directory())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restarted.Close() }()
	if _, _, fresh := unknownPreloadEntries(restarted); len(fresh) != 1 {
		t.Fatal("lost the original baseline")
	}
	if due, paused := preloadRemovalDue(t.Context(), debianHost, preloadCfg(), restarted); due || paused != nil {
		t.Fatal("would hold the just restored library again")
	}
	if _, owned := settledPreload(restarted, []string{lib}); len(owned) != 0 {
		t.Fatal("cached an answer that never arrived")
	}
}

func TestPreloadDoubtWithUnresolvedEntry(t *testing.T) {
	h, st, _, calls, known := preloadAttack(t, debianHost)
	lib := h.library(t, "agent.so")
	h.fails = true
	body := known + lib + "\nbare.so\n"
	putFile(t, h.file, body)
	h.respond(t, st)
	h.respond(t, st)
	if *calls != 2 || h.content(t) != body {
		t.Fatalf("unresolved name caused a second hold: %d calls, file %q", *calls, h.content(t))
	}
}

func TestPreloadCorruptReserveCannotPreventRecovery(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	lib := h.library(t, "agent.so")
	h.owned = []string{lib}
	body := known + lib + "\n"
	putFile(t, h.file, body)
	list, _, _ := unknownPreloadEntries(st)
	RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: list, Hold: true}, false)
	check, _, err := readPreloadCheck()
	if err != nil {
		t.Fatal(err)
	}
	reserve := filepath.Join(filepath.Dir(h.file), check.Reserve)
	putFile(t, reserve, "unrelated")
	FinishPreloadCheck(t.Context(), preloadCfg(), st)
	if h.content(t) != body {
		t.Fatal("did not restore from the intact saved copy")
	}
	if data, err := os.ReadFile(reserve); err != nil || string(data) != "unrelated" {
		t.Fatal("removed unrelated file")
	}
}

// A sparse file costs its owner nothing and would keep the daemon reading for
// hours. It gets no digest, and the second answer still takes it off.
func TestPreloadHugeLibraryIsNotRead(t *testing.T) {
	for family, info := range preloadFamilies {
		t.Run(family, func(t *testing.T) {
			h, st, _, calls, known := preloadAttack(t, info)
			foreign, packaged := h.library(t, "foreign.so"), h.library(t, "packaged.so")
			h.owned = []string{packaged}
			for _, lib := range []string{foreign, packaged} {
				if err := os.Truncate(lib, preloadDigestLimit+1); err != nil {
					t.Fatal(err)
				}
				if digest := preloadDigests([]string{lib}); digest[0] != "" {
					t.Fatalf("read a library over the limit: %q", digest)
				}
			}
			putFile(t, h.file, known+foreign+"\n"+packaged+"\n")
			removed, unverified := h.respond(t, st)
			if len(removed) != 1 || !strings.Contains(removed[0], foreign) || len(unverified) != 0 || h.content(t) != known+packaged+"\n" {
				t.Fatalf("removed %q, unverified %q, content %q", removed, unverified, h.content(t))
			}
			settled, owned := settledPreload(st, []string{packaged})
			if len(settled) != 1 || len(owned) != 0 {
				t.Errorf("settled %q, owned %q, want a doubt", settled, owned)
			}
			before := *calls
			h.respond(t, st)
			if *calls != before {
				t.Error("taken off the list again the same day")
			}
		})
	}
}

// Many names, also for one file, add up to the same endless read. The answer
// for a name past the limit must hold too, or it goes off the list every time.
func TestPreloadManyLibrariesShareOneLimit(t *testing.T) {
	h, st, _, calls, known := preloadAttack(t, debianHost)
	big := h.library(t, "big.so")
	if err := os.Truncate(big, preloadDigestLimit/2); err != nil {
		t.Fatal(err)
	}
	names := []string{big}
	for i := range 3 {
		name := fmt.Sprintf("%s.%d", big, i)
		if err := os.Link(big, name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	h.owned = names
	// The first two are confirmed on their own, so later answers start behind them.
	for _, n := range []int{2, 4} {
		putFile(t, h.file, known+strings.Join(names[:n], "\n")+"\n")
		if removed, unverified := h.respond(t, st); len(removed)+len(unverified) != 0 {
			t.Fatalf("removed %q, unverified %q", removed, unverified)
		}
	}
	if settled, owned := settledPreload(st, names); !slices.Equal(settled, names) || !slices.Equal(owned, names[:2]) {
		t.Errorf("settled %q, owned %q, want all settled and two owned", settled, owned)
	}
	before := *calls
	if h.respond(t, st); *calls != before {
		t.Error("taken off the list again the same day")
	}
}
