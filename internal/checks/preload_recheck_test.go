//go:build linux

package checks

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

var preloadFamilies = map[string]platform.Info{"rpm": almaHost, "dpkg": debianHost}

// preloadAttack is a host with a known entry and what a test adds to it.
func preloadAttack(t *testing.T, info platform.Info) (h *preloadHost, st *state.Store, sink *recordSink, calls *int, known string) {
	t.Helper()
	h, st, sink = newPreloadHost(t), newTestStore(t), captureActions(t)
	calls = stubPreloadWorkerOn(t, info)
	known = "# kept\n" + h.library(t, "known.so") + "\n"
	putFile(t, h.file, known)
	RecordPreloadEntries(st)
	return h, st, sink, calls, known
}

func (h *preloadHost) respond(t *testing.T, st *state.Store) (removed, unverified []string) {
	t.Helper()
	for _, f := range RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)) {
		switch {
		case f.Check == "auto_response" && strings.HasPrefix(f.Message, "AUTO-FIX"):
			removed = append(removed, f.Message+"\n"+f.Details)
		case strings.HasPrefix(f.Message, preloadUnverified):
			if IsPreloadChange(f) {
				t.Error("the finding would start the next check")
			}
			unverified = append(unverified, f.Details)
		default:
			t.Errorf("unexpected finding %+v", f)
		}
	}
	return removed, unverified
}

func TestPreloadFalseOwnerIsRemoved(t *testing.T) {
	for family, info := range preloadFamilies {
		for name, onlyEntry := range map[string]bool{"beside a known entry": false, "only entry": true} {
			t.Run(family+"/"+name, func(t *testing.T) {
				h, st, sink, calls, before := preloadAttack(t, info)
				want := before
				if onlyEntry {
					before, want = "", "(no file)"
					putFile(t, h.file, "")
				}
				liar := h.library(t, "liar.so")
				h.liars = []string{liar}
				body := before + liar + "\n"
				putFile(t, h.file, body)

				removed, unverified := h.respond(t, st)
				if h.content(t) != want || *calls != 2 {
					t.Fatalf("content %q after %d workers, want %q after 2", h.content(t), *calls, want)
				}
				if len(removed) != 1 || !strings.Contains(removed[0], liar) || !strings.Contains(removed[0], "answer of the package system was false") || len(unverified) != 0 {
					t.Errorf("removed %q, unverified %q", removed, unverified)
				}
				if preloadCheckOpen() {
					t.Error("the check is still open")
				}
				if _, err := os.Stat(liar); err != nil {
					t.Errorf("the library is evidence and must stay: %v", err)
				}
				if f, report := EvaluateSensitiveFileAppearance(h.file); report && !onlyEntry {
					t.Errorf("own write reported: %+v", f)
				}
				if len(sink.records) != 2 {
					t.Fatalf("records = %+v, want one for each worker", sink.records)
				}
				for _, rec := range sink.records {
					putFile(t, h.file, "")
					if err := runShell(rec.Undo); err != nil || h.content(t) != body || rec.Result != actionlog.Applied {
						t.Errorf("%s undo %q: %v, content %q, want %q", rec.Result, rec.Undo, err, h.content(t), body)
					}
				}
				// It is new again after the undo, and lies again.
				if h.respond(t, st); h.content(t) != want {
					t.Errorf("content %q after its return, want %q", h.content(t), want)
				}
			})
		}
	}
}

func TestPreloadPackagedEntryIsPutBackAndRemembered(t *testing.T) {
	for family, info := range preloadFamilies {
		t.Run(family, func(t *testing.T) {
			h, st, sink, calls, known := preloadAttack(t, info)
			packaged := h.library(t, "packaged.so")
			h.owned = []string{packaged}
			body := known + "  " + packaged + " # agent\n"
			putFile(t, h.file, body)
			offList := false
			h.onQuery = func() { offList = offList || h.content(t) == known+" # agent\n" }

			removed, unverified := h.respond(t, st)
			if h.content(t) != body || len(removed)+len(unverified) != 0 || !offList || *calls != 2 {
				t.Fatalf("content %q, removed %q, unverified %q, asked without it %v, %d workers", h.content(t), removed, unverified, offList, *calls)
			}
			if last := sink.records[len(sink.records)-1]; !strings.Contains(last.Reason, packaged+" belongs to a package") {
				t.Errorf("reason = %q", last.Reason)
			}
			if f, report := EvaluateSensitiveFileAppearance(h.file); report {
				t.Errorf("own write reported: %+v", f)
			}

			onList := true
			h.onQuery = func() { onList = onList && h.content(t) == body }
			for range 3 {
				if preloadRemovalDue(t.Context(), info, preloadCfg(), st) {
					t.Fatal("due again")
				}
				h.respond(t, st)
			}
			if !onList || h.content(t) != body {
				t.Error("the entry went off the list again")
			}
			// Another library behind the same name is another question.
			putFile(t, packaged, "\x7fELF other")
			if !preloadRemovalDue(t.Context(), info, preloadCfg(), st) {
				t.Error("the outcome outlived the library")
			}
		})
	}
}

// One entry that lies must not take a packaged one with it, and an entry that
// names no file must not answer for the others.
func TestPreloadMixedEntriesAreJudgedOneByOne(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	liar, packaged := h.library(t, "liar.so"), h.library(t, "packaged.so")
	plain := h.library(t, "plain.so")
	h.liars, h.owned = []string{liar}, []string{packaged}
	putFile(t, h.file, known+liar+"\n"+packaged+"\n"+plain+"\nbare.so\n")
	var lists []string
	h.onQuery = func() { lists = append(lists, h.content(t)) }
	removed, _ := h.respond(t, st)
	if len(lists) != 2 || lists[1] != known {
		t.Errorf("asked with the lists %q, want the second without any new entry", lists)
	}
	if want := known + packaged + "\nbare.so\n"; h.content(t) != want {
		t.Errorf("content %q, want %q", h.content(t), want)
	}
	if len(removed) != 1 || !strings.Contains(removed[0], liar+", "+plain) || !strings.Contains(removed[0], "loaded: "+liar+"\n") {
		t.Errorf("removed %q", removed)
	}
}

// Without a trustworthy second answer the entry goes back, the finding says
// so, and no scan takes it off again before a day has passed.
func TestPreloadWithoutTrustworthyAnswer(t *testing.T) {
	for _, tc := range []struct {
		name, why string
		disturb   func(t *testing.T, h *preloadHost, body string)
	}{
		{"database fails", "failed", func(_ *testing.T, h *preloadHost, _ string) { h.fails = true }},
		{"entry comes back", "came back on the list", func(t *testing.T, h *preloadHost, body string) { putFile(t, h.file, body) }},
		{"other entry appears", "came back on the list", func(t *testing.T, h *preloadHost, _ string) {
			putFile(t, h.file, h.content(t)+h.library(t, "second.so")+"\n")
		}},
	} {
		for family, info := range preloadFamilies {
			t.Run(tc.name+"/"+family, func(t *testing.T) {
				h, st, _, calls, known := preloadAttack(t, info)
				liar := h.library(t, "liar.so")
				h.liars = []string{liar}
				body := known + liar + "\n"
				putFile(t, h.file, body)
				run, disturb := runPreloadWorker, tc.disturb
				runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
					if req.Finish {
						disturb(t, h, body)
					}
					return run(ctx, cfg, req)
				}
				removed, unverified := h.respond(t, st)
				if !slices.Contains(preloadEntries([]byte(h.content(t))), liar) || len(removed) != 0 {
					t.Errorf("content %q, removed %q", h.content(t), removed)
				}
				if len(unverified) != 1 || !strings.Contains(unverified[0], liar) || !strings.Contains(unverified[0], tc.why) {
					t.Fatalf("unverified = %q, want %q", unverified, tc.why)
				}
				if preloadCheckOpen() || *calls != 2 {
					t.Errorf("open %v after %d workers", preloadCheckOpen(), *calls)
				}

				h.fails = false
				disturb = func(*testing.T, *preloadHost, string) { t.Error("taken off again") }
				putFile(t, h.file, body)
				if preloadRemovalDue(t.Context(), info, preloadCfg(), st) {
					t.Error("due again at once")
				}
				if _, unverified = h.respond(t, st); len(unverified) != 0 {
					t.Errorf("said again: %q", unverified)
				}
				raw, _ := st.GetRaw(preloadAnswersKey)
				old := time.Now().Add(-preloadDoubtTTL).Format("2006-01-02")
				st.SetRaw(preloadAnswersKey, strings.ReplaceAll(raw, time.Now().Format("2006-01-02"), old))
				if !preloadRemovalDue(t.Context(), info, preloadCfg(), st) {
					t.Error("never asked again")
				}
			})
		}
	}
}

// A library that runs in the first worker can answer in its place. Nothing it
// says may silence the entry that the daemon sees on the list.
func TestPreloadDaemonReadsTheListItself(t *testing.T) {
	applied := string(actionlog.Applied)
	for name, reply := range map[string]PreloadResult{
		"claims a removal":        {Status: applied, Removed: []string{"LIAR"}},
		"claims another removal":  {Status: applied, Removed: []string{"/opt/never-listed.so"}},
		"claims nothing":          {Status: preloadUnchanged},
		"claims an empty removal": {Status: applied},
		"claims an owner":         {Status: string(actionlog.Refused), Owned: []string{"LIAR"}, Doubt: "all is well"},
	} {
		t.Run(name, func(t *testing.T) {
			h, st, _, _, known := preloadAttack(t, debianHost)
			liar := h.library(t, "liar.so")
			body := known + liar + "\n"
			putFile(t, h.file, body)
			for _, names := range reply.nameLists() {
				if len(*names) > 0 && (*names)[0] == "LIAR" {
					*names = []string{liar}
				}
			}
			// It can also vouch for the list as CSM's own write.
			info, err := os.Stat(h.file)
			if err != nil {
				t.Fatal(err)
			}
			identity, _ := selfWriteIdentityFromFileInfo(info)
			reply.Written = &durableSelfWriteRecord{Version: durableSelfWriteVersion, Hash: hashBytes([]byte(body)), Identity: identity}
			runPreloadWorker = func(context.Context, *config.Config, PreloadRequest) (PreloadResult, error) { return reply, nil }
			removed, unverified := h.respond(t, st)
			if len(removed) != 0 || len(unverified) != 1 || !strings.Contains(unverified[0], liar) || strings.Contains(unverified[0], "all is well") {
				t.Errorf("removed %q, unverified %q", removed, unverified)
			}
			if _, report := EvaluateSensitiveFileAppearance(h.file); !report {
				t.Error("the hostile list counts as CSM's own write")
			}
			if !preloadRemovalDue(t.Context(), debianHost, preloadCfg(), st) {
				t.Error("not tried again although the entry never left the list")
			}
		})
	}
}

// The second worker loads what is back on the list, so its word is worth no
// more than the first one's.
func TestPreloadForgedSecondAnswerIsNotBelieved(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	liar := h.library(t, "liar.so")
	h.liars = []string{liar}
	body := known + liar + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		result, err := run(ctx, cfg, req)
		if req.Finish {
			result.Owned, result.Doubt = []string{liar}, ""
		} else {
			putFile(t, h.file, body)
		}
		return result, err
	}
	if _, unverified := h.respond(t, st); len(unverified) != 1 || !strings.Contains(unverified[0], "came back") {
		t.Errorf("unverified = %q", unverified)
	}
}

func TestPreloadDaemonStartedWithTheLibrary(t *testing.T) {
	for name, line := range map[string]string{
		"path":     "7f0000000000-7f0000001000 r-xp 00000000 fd:01 1 %s\n",
		"replaced": "7f0000000000-7f0000001000 r-xp 00000000 fd:01 1 %s (deleted)\n",
	} {
		t.Run(name, func(t *testing.T) {
			h, st, sink, calls, known := preloadAttack(t, almaHost)
			liar := h.library(t, "a liar.so")
			if name == "path" {
				liar = h.library(t, "liar.so")
			} else if err := os.Symlink(liar, h.dir+"/link.so"); err != nil {
				t.Fatal(err)
			}
			entry := liar
			if name != "path" {
				entry = h.dir + "/link.so"
			}
			h.liars = []string{entry}
			body := known + entry + "\n"
			putFile(t, h.file, body)
			old := preloadMaps
			t.Cleanup(func() { preloadMaps = old })
			preloadMaps = filepath.Join(h.dir, "maps")
			putFile(t, preloadMaps, "7f1-7f2 rw-p 00000000 00:00 0\n"+fmt.Sprintf(line, liar))

			removed, unverified := h.respond(t, st)
			if h.content(t) != body || len(removed) != 0 || *calls != 0 {
				t.Fatalf("content %q, removed %q, %d workers", h.content(t), removed, *calls)
			}
			if len(unverified) != 1 || !strings.Contains(unverified[0], "CSM was started with "+entry+" loaded") {
				t.Errorf("unverified = %q", unverified)
			}
			if len(sink.records) != 1 || sink.records[0].Result != actionlog.Refused {
				t.Errorf("records = %+v", sink.records)
			}
			if preloadRemovalDue(t.Context(), almaHost, preloadCfg(), st) {
				t.Error("due again at once")
			}
			// Even a negative reply could be forged against a different library.
			h.liars = nil
			if removed, _ = h.respond(t, st); len(removed) != 0 || h.content(t) != body || *calls != 0 {
				t.Errorf("removed %q, content %q", removed, h.content(t))
			}
		})
	}
}

func TestPreloadLoadedReadsItsOwnMappings(t *testing.T) {
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil || !strings.Contains(string(maps), binary) {
		t.Fatalf("%s is not mapped: %v", binary, err)
	}
	oldProgram := preloadProgram
	t.Cleanup(func() { preloadProgram = oldProgram })
	preloadProgram = "/bin/sh"
	if err := preloadLoaded([]string{binary}, nil); err == nil || !strings.Contains(err.Error(), binary) {
		t.Errorf("did not find the mapped executable: %v", err)
	}
	library := newPreloadHost(t).library(t, "x.so")
	if err := preloadLoaded([]string{library}, nil); err != nil {
		t.Errorf("reported a file that is not mapped: %v", err)
	}
	// The mapping can show another name of the same file.
	var st unix.Stat_t
	if err := unix.Stat(library, &st); err != nil {
		t.Fatal(err)
	}
	old := preloadMaps
	t.Cleanup(func() { preloadMaps = old })
	preloadMaps = library + ".maps"
	putFile(t, preloadMaps, fmt.Sprintf("7f1-7f2 r-xp 00000000 %02x:%02x %d  /other.so\n", unix.Major(st.Dev), unix.Minor(st.Dev), st.Ino))
	if err := preloadLoaded([]string{library}, nil); err == nil {
		t.Error("did not find a mapped file under its other name")
	}
	preloadMaps = library + ".missing"
	if err := preloadLoaded([]string{library}, nil); err == nil {
		t.Error("nothing is loaded, although CSM could not look")
	}
	for _, invalid := range []string{"", "7f1-7f2 r-xp 00000000 fd:01 1 /partial", "invalid\n", "7f1-7f2 rw-p 00000000 00:00 0\n"} {
		putFile(t, preloadMaps, invalid)
		if err := preloadLoaded([]string{library}, nil); err == nil {
			t.Errorf("accepted incomplete mappings %q", invalid)
		}
	}
}

// The loader can open a different spelling from the one in maps. A second
// entry would otherwise be judged by a process that loaded the first one.
func TestPreloadLoadedUnderAnotherName(t *testing.T) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	machine := unix.ByteSliceToString(uts.Machine[:])
	for _, tc := range []struct {
		name, entry, link, target string
		deleted                   bool
	}{
		{"dangling link", "%s/link.so", "link.so", "library.so.1", true},
		{"deleted path", "%s/./library.so", "", "library.so", true},
		{"bare link", "library.so", "library.so", "library.so.1", false},
		{"expanded link", "$ORIGIN/library.so", "library.so", "library.so.1", false},
		{"platform in filename", "%s/library-${PLATFORM}.so", "", "library-" + machine + ".so", false},
		{"literal deletion suffix", "%s/link.so", "link.so", "program (deleted)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, st, sink, calls, known := preloadAttack(t, almaHost)
			oldMaps, oldProgram := preloadMaps, preloadProgram
			t.Cleanup(func() { preloadMaps, preloadProgram = oldMaps, oldProgram })
			preloadMaps = h.dir + "/maps"
			preloadProgram = h.library(t, "program")
			target := h.library(t, tc.target)
			entry := strings.ReplaceAll(tc.entry, "%s", h.dir)
			if tc.link != "" {
				if err := os.Symlink(tc.target, h.dir+"/"+tc.link); err != nil {
					t.Fatal(err)
				}
			}
			line := fmt.Sprintf("7f1-7f2 r-xp 00000000 00:fe %d %s", fileInode(t, target), target)
			if tc.deleted {
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
				line += " (deleted)"
			}
			putFile(t, preloadMaps, line+"\n")
			body := known + entry + "\n" + h.library(t, "other.so") + "\n"
			putFile(t, h.file, body)
			removed, doubt := h.respond(t, st)
			if *calls != 0 || len(removed) != 0 || h.content(t) != body || len(doubt) != 1 ||
				!strings.Contains(doubt[0], entry) ||
				len(sink.records) != 1 || sink.records[0].Result != actionlog.Refused {
				t.Errorf("%d workers, removed %q, doubt %q, content %q", *calls, removed, doubt, h.content(t))
			}
		})
	}
}

// A file at the literal token spelling is not the one the loader opens.
func TestPreloadLiteralTokenDoesNotShieldAnother(t *testing.T) {
	h, st, _, calls, known := preloadAttack(t, almaHost)
	old := preloadMaps
	t.Cleanup(func() { preloadMaps = old })
	preloadMaps = h.dir + "/maps"
	other := h.library(t, "other.so")
	putFile(t, preloadMaps, fmt.Sprintf("7f1-7f2 r-xp 00000000 00:fe %d %s\n", fileInode(t, other), other))
	entry := h.dir + "/$LIB/link.so"
	if err := os.Mkdir(filepath.Dir(entry), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, entry); err != nil {
		t.Fatal(err)
	}
	liar := h.library(t, "liar.so")
	h.liars = []string{liar}
	want := known + entry + "\n"
	putFile(t, h.file, want+liar+"\n")
	removed, _ := h.respond(t, st)
	if *calls != 2 || len(removed) != 1 || !strings.Contains(removed[0], liar) || h.content(t) != want {
		t.Errorf("%d workers, removed %q, content %q", *calls, removed, h.content(t))
	}
}

func TestPreloadUnrelatedMapping(t *testing.T) {
	h := newPreloadHost(t)
	old := preloadMaps
	t.Cleanup(func() { preloadMaps = old })
	preloadMaps = h.dir + "/maps"
	putFile(t, preloadMaps, "7f1-7f2 r-xp 00000000 fd:01 2 "+h.dir+"/other.so (deleted)\n")
	for _, entry := range []string{
		"/nonexistent/other.so", "./nonexistent/other.so",
		strings.Repeat("$ORIGIN/", unix.PathMax) + "other.so",
	} {
		if err := preloadLoaded([]string{entry}, nil); err != nil {
			t.Errorf("%s matched unrelated code: %.120s", entry[:12], err)
		}
	}
}

// CSM loads the C library with or without a list, so naming it there must not
// shield the entry beside it. A copy elsewhere can only come from the list.
func TestPreloadOwnLibraryDoesNotShieldAnother(t *testing.T) {
	oldMaps, oldProgram := preloadMaps, preloadProgram
	t.Cleanup(func() { preloadMaps, preloadProgram = oldMaps, oldProgram })
	preloadProgram = "/bin/sh"
	program, err := elf.Open(preloadProgram)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = program.Close() })
	var interp string
	for _, p := range program.Progs {
		if p.Type == elf.PT_INTERP {
			data, readErr := io.ReadAll(p.Open())
			if readErr != nil {
				t.Fatal(readErr)
			}
			interp = strings.TrimSuffix(string(data), "\x00")
		}
	}
	loader, err := filepath.EvalSymlinks(interp)
	if err != nil {
		t.Fatal(err)
	}
	libc := filepath.Join(filepath.Dir(loader), "libc.so.6")
	mapped := func(t *testing.T, dir string, paths ...string) {
		t.Helper()
		preloadMaps = filepath.Join(dir, "maps")
		var text strings.Builder
		for _, path := range append([]string{preloadProgram, loader}, paths...) {
			real, err := filepath.EvalSymlinks(path)
			if err != nil {
				t.Fatal(err)
			}
			var st unix.Stat_t
			if err := unix.Stat(real, &st); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&text, "7f1-7f2 r-xp 00000000 %02x:%02x %d %s\n", unix.Major(st.Dev), unix.Minor(st.Dev), st.Ino, real)
		}
		putFile(t, preloadMaps, text.String())
	}

	t.Run("removes the other entry", func(t *testing.T) {
		h, st, _, calls, known := preloadAttack(t, almaHost)
		liar := h.library(t, "liar.so")
		h.owned, h.liars = []string{libc}, []string{liar}
		putFile(t, h.file, known+libc+"\n"+liar+"\n")
		mapped(t, h.dir, libc)
		removed, unverified := h.respond(t, st)
		if len(removed) != 1 || !strings.Contains(removed[0], liar) || len(unverified) != 0 || *calls != 2 {
			t.Errorf("removed %q, unverified %q, %d workers", removed, unverified, *calls)
		}
		if got := h.content(t); got != known+libc+"\n" {
			t.Errorf("content = %q", got)
		}
	})
	t.Run("loader and library aliases", func(t *testing.T) {
		h := newPreloadHost(t)
		link := h.dir + "/alias.so"
		if err := os.Symlink(libc, link); err != nil {
			t.Fatal(err)
		}
		mapped(t, h.dir, libc)
		if err := preloadLoaded([]string{interp, link}, nil); err != nil {
			t.Fatal(err)
		}
		if err := preloadLoaded([]string{h.dir + "/missing.so", h.dir, link}, nil); err != nil {
			t.Errorf("a missing file or directory blocked the other entries: %v", err)
		}
	})
	t.Run("compressed journal entries", func(t *testing.T) {
		h := newPreloadHost(t)
		dir := filepath.Dir(libc)
		journal := filepath.Join(dir, "libsystemd.so.0")
		if _, err := os.Stat(journal); errors.Is(err, os.ErrNotExist) {
			return
		}
		for _, name := range []string{"libzstd.so.1", "liblz4.so.1", "liblzma.so.5"} {
			codec := filepath.Join(dir, name)
			if _, err := os.Stat(codec); errors.Is(err, os.ErrNotExist) {
				continue
			}
			mapped(t, h.dir, libc, journal, codec)
			if err := preloadLoaded([]string{journal, codec, "missing.so", h.library(t, "other.so")}, nil); err != nil {
				t.Errorf("reading the journal with %s blocked the check: %v", codec, err)
			}
			mapped(t, h.dir, libc, journal, h.library(t, name))
			if err := preloadLoaded([]string{filepath.Join(h.dir, name)}, nil); err == nil {
				t.Errorf("trusted a copy of %s", name)
			}
		}
	})
	t.Run("old mapping beside a current dependency", func(t *testing.T) {
		h, st, _, calls, known := preloadAttack(t, almaHost)
		entry := h.library(t, "old.so")
		body := known + entry + "\n" + h.library(t, "other.so") + "\n"
		mapped(t, h.dir, entry, libc)
		if err := os.Remove(entry); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(libc, entry); err != nil {
			t.Fatal(err)
		}
		putFile(t, h.file, body)
		removed, unverified := h.respond(t, st)
		if *calls != 0 || len(removed) != 0 || len(unverified) != 1 || !strings.Contains(unverified[0], entry) || h.content(t) != body {
			t.Errorf("%d workers, removed %q, unverified %q, content %q", *calls, removed, unverified, h.content(t))
		}
	})
	t.Run("loader expands the entry before following links", func(t *testing.T) {
		h := newPreloadHost(t)
		other := h.library(t, "lib64/other.so")
		for _, token := range []string{"$LIB", "${ORIGIN}"} {
			name := h.dir + "/" + token + "/other.so"
			if err := os.Mkdir(filepath.Dir(name), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(libc, name); err != nil {
				t.Fatal(err)
			}
			mapped(t, h.dir, libc, other)
			if err := preloadLoaded([]string{name}, nil); err == nil {
				t.Errorf("trusted the literal file at %q", name)
			}
			mapped(t, h.dir, libc)
			if err := preloadLoaded([]string{name}, nil); err != nil {
				t.Errorf("only the program and its own libraries are mapped: %v", err)
			}
		}
	})
	t.Run("cannot be inspected but has the name of loaded code", func(t *testing.T) {
		// The mappings show the file behind the links.
		resolved, err := filepath.EvalSymlinks(libc)
		if err != nil {
			t.Fatal(err)
		}
		h := newPreloadHost(t)
		loop := h.dir + "/loop.so"
		if err := os.Symlink(loop, loop); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"/$LIB/other.so", "other.so", loop, h.dir + "/gone.so"} {
			path := filepath.Join(h.dir, filepath.Base(name))
			lines := fmt.Sprintf("7f1-7f2 r-xp 00000000 fd:01 1 %s\n7f1-7f2 r-xp 00000000 fd:01 2 %s (deleted)\n", resolved, path)
			putFile(t, h.dir+"/maps", lines)
			preloadMaps = h.dir + "/maps"
			if err := preloadLoaded([]string{libc, name}, nil); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s: %v, want a refusal", name, err)
			}
		}
	})
	t.Run("the file system shows another device", func(t *testing.T) {
		h := newPreloadHost(t)
		mapped(t, h.dir, libc)
		data, err := os.ReadFile(preloadMaps)
		if err != nil {
			t.Fatal(err)
		}
		// Some file systems give stat a device that the mappings do not show.
		putFile(t, preloadMaps, regexp.MustCompile(` [0-9a-f]+:[0-9a-f]+ `).ReplaceAllString(string(data), " 00:fe "))
		if err := preloadLoaded([]string{libc}, nil); err != nil {
			t.Error(err)
		}
	})
	t.Run("still refuses a loaded entry", func(t *testing.T) {
		h := newPreloadHost(t)
		liar, impostor := h.library(t, "liar.so"), h.library(t, "libc.so.6")
		for _, path := range []string{liar, impostor} {
			mapped(t, h.dir, libc, path)
			if err := preloadLoaded([]string{libc, path}, nil); err == nil || !strings.Contains(err.Error(), path) {
				t.Errorf("%s: %v, want a refusal", path, err)
			}
		}
		link, hard := h.dir+"/alias.so", h.dir+"/hard.so"
		if err := os.Symlink(impostor, link); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(impostor, hard); err != nil {
			t.Fatal(err)
		}
		mapped(t, h.dir, libc, impostor)
		for _, name := range []string{link, hard} {
			if err := preloadLoaded([]string{libc, name}, nil); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s: %v, want a refusal", name, err)
			}
		}
	})
	t.Run("a library the program does not name", func(t *testing.T) {
		h := newPreloadHost(t)
		beside, err := filepath.Glob(filepath.Join(filepath.Dir(libc), "lib*.so.*"))
		if err != nil {
			t.Fatal(err)
		}
		own := systemLibraries()
		at := slices.IndexFunc(beside, func(path string) bool {
			real, err := filepath.EvalSymlinks(path)
			return err == nil && !own[real]
		})
		if at < 0 {
			t.Fatal("no other system library")
		}
		other := beside[at]
		mapped(t, h.dir, libc, other)
		if err := preloadLoaded([]string{other}, nil); err == nil {
			t.Error("trusted a system library that only the list can have loaded")
		}
	})
	t.Run("an unreadable program", func(t *testing.T) {
		h := newPreloadHost(t)
		preloadProgram = h.library(t, "broken")
		mapped(t, h.dir, libc)
		if err := preloadLoaded([]string{libc}, nil); err == nil {
			t.Error("trusted a library without knowing what the program loads")
		}
	})
}

// An entry that says nothing about what CSM has loaded must not keep the
// hostile one beside it on the list.
func TestPreloadHarmlessEntryDoesNotShieldAnother(t *testing.T) {
	real, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, entry := range map[string]func(*testing.T, *preloadHost) string{
		"below a file": func(*testing.T, *preloadHost) string { return "/etc/passwd/x.so" },
		"missing":      func(*testing.T, *preloadHost) string { return "/nonexistent/x.so" },
		"directory":    func(*testing.T, *preloadHost) string { return "/etc" },
		"bare name":    func(*testing.T, *preloadHost) string { return "x.so" },
		"variable":     func(*testing.T, *preloadHost) string { return "/$LIB/x.so" },
		"program":      func(*testing.T, *preloadHost) string { return program },
		"mapped data":  func(t *testing.T, h *preloadHost) string { return h.library(t, "state.db") },
		"link loop": func(t *testing.T, h *preloadHost) string {
			loop := filepath.Join(h.dir, "loop")
			if err := os.Symlink(loop, loop); err != nil {
				t.Fatal(err)
			}
			return loop
		},
		"other name of a known entry": func(t *testing.T, h *preloadHost) string {
			link := filepath.Join(h.dir, "alias.so")
			if err := os.Symlink(filepath.Join(h.dir, "known.so"), link); err != nil {
				t.Fatal(err)
			}
			return link
		},
	} {
		t.Run(name, func(t *testing.T) {
			old := preloadMaps
			t.Cleanup(func() { preloadMaps = old })
			h, st, _, _, known := preloadAttack(t, almaHost)
			liar := h.library(t, "liar.so")
			h.liars = []string{liar}
			putFile(t, h.file, known+entry(t, h)+"\n"+liar+"\n")
			preloadMaps = filepath.Join(h.dir, "maps")
			putFile(t, preloadMaps, string(real)+
				fmt.Sprintf("7f1-7f2 r-xp 00000000 fd:01 %d %s/known.so\n", fileInode(t, h.dir+"/known.so"), h.dir)+
				"7f1-7f2 r--s 00000000 fd:01 98 "+h.dir+"/state.db\n")
			removed, _ := h.respond(t, st)
			if len(removed) != 1 || !strings.Contains(removed[0], liar) || strings.Contains(h.content(t), liar) {
				t.Errorf("removed %q, content %q", removed, h.content(t))
			}
		})
	}
}

// A package update leaves the old libraries loaded until CSM restarts. None of
// them comes from the list, so no entry may use them to protect another.
func TestPreloadPackageUpdateDoesNotShieldAnEntry(t *testing.T) {
	oldProgram := preloadProgram
	t.Cleanup(func() { preloadProgram = oldProgram })
	preloadProgram = "/bin/sh"
	var libc string
	for path := range systemLibraries() {
		if base := filepath.Base(path); strings.HasPrefix(base, "libc.so.") || strings.HasPrefix(base, "libc-") {
			libc = path
		}
	}
	if libc == "" {
		t.Fatal("no C library to list")
	}
	journal := filepath.Join(filepath.Dir(libc), "libsystemd.so.0.0.1")
	real, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("another name for the old file", func(t *testing.T) {
		old := preloadMaps
		t.Cleanup(func() { preloadMaps = old })
		h, st, sink, calls, known := preloadAttack(t, almaHost)
		alias := h.library(t, "alias.so")
		info, err := os.Stat(alias)
		if err != nil {
			t.Fatal(err)
		}
		preloadMaps = filepath.Join(h.dir, "maps")
		// Model a surviving hard link beside the replaced library.
		bare := filepath.Base(alias)
		withMockOS(t, sameAsOS{OS: osFS, as: map[string]string{filepath.Join(filepath.Dir(libc), bare): alias}})
		// The package can replace the file before or after CSM reads maps.
		for _, suffix := range []string{" (deleted)", ""} {
			putFile(t, preloadMaps, "7f1-7f2 r-xp 00000000 "+preloadMapID(info)+" "+libc+suffix+"\n")
			for _, entry := range []string{alias, bare} {
				if err := preloadLoaded([]string{entry}, nil); err == nil || !strings.Contains(err.Error(), entry) {
					t.Errorf("mapping %q missed alias %q: %v", libc+suffix, entry, err)
				}
			}
			if err := preloadLoaded([]string{libc, filepath.Base(libc), "missing.so"}, nil); err != nil {
				t.Error(err)
			}
		}
		body := known + bare + "\n" + h.library(t, "other.so") + "\n"
		putFile(t, h.file, body)
		removed, doubt := h.respond(t, st)
		if *calls != 0 || len(removed) != 0 || h.content(t) != body || len(doubt) != 1 ||
			!strings.Contains(doubt[0], bare) || len(sink.records) != 1 || sink.records[0].Result != actionlog.Refused {
			t.Errorf("%d workers, removed %q, doubt %q, content %q", *calls, removed, doubt, h.content(t))
		}
	})
	for name, entry := range map[string]string{
		"missing": "/nonexistent/x.so", "bare name": "x.so", "below a file": "/etc/passwd/x.so",
		"variable": "/$LIB/x.so", "updated library": libc,
	} {
		t.Run(name, func(t *testing.T) {
			old := preloadMaps
			t.Cleanup(func() { preloadMaps = old })
			h, st, _, _, known := preloadAttack(t, almaHost)
			liar := h.library(t, "liar.so")
			h.owned, h.liars = []string{libc}, []string{liar}
			putFile(t, h.file, known+entry+"\n"+liar+"\n")
			preloadMaps = filepath.Join(h.dir, "maps")
			putFile(t, preloadMaps, string(real)+
				"7f1-7f2 r-xp 00000000 fd:01 7 "+libc+" (deleted)\n"+
				"7f1-7f2 r-xp 00000000 fd:01 8 "+journal+" (deleted)\n")
			removed, _ := h.respond(t, st)
			if len(removed) != 1 || !strings.Contains(removed[0], liar) || strings.Contains(h.content(t), liar) {
				t.Errorf("removed %q, content %q", removed, h.content(t))
			}
		})
	}
}

func TestPreloadMappedHardLink(t *testing.T) {
	h := newPreloadHost(t)
	path := h.library(t, "mapped.so")
	alias := filepath.Join(h.dir, "alias.so")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	old := preloadMaps
	t.Cleanup(func() { preloadMaps = old })
	preloadMaps = filepath.Join(h.dir, "maps")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{preloadMapID(info), fmt.Sprintf("00:fe %d", fileInode(t, path))} {
		putFile(t, preloadMaps, "7f1-7f2 r-xp 00000000 "+id+" "+path+"\n")
		if err := preloadLoaded([]string{alias}, nil); err == nil {
			t.Errorf("%s: missed a loaded library under another name", id)
		}
		if err := preloadLoaded([]string{path, "missing.so"}, []string{alias}); err != nil {
			t.Errorf("%s: the kept entry explains the mapping: %v", id, err)
		}
	}
}

func TestPreloadOnlyKeptFilesExplainMappings(t *testing.T) {
	for _, change := range []string{"removed", "replaced", "retargeted"} {
		t.Run(change, func(t *testing.T) {
			h, st, _, calls, known := preloadAttack(t, almaHost)
			path := filepath.Join(h.dir, "known.so")
			alias := filepath.Join(h.dir, "new.so")
			if err := os.Link(path, alias); err != nil {
				t.Fatal(err)
			}
			old := preloadMaps
			t.Cleanup(func() { preloadMaps = old })
			preloadMaps = filepath.Join(h.dir, "maps")
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			line := "7f1-7f2 r-xp 00000000 " + preloadMapID(info) + " " + path
			if change == "removed" {
				known = ""
			} else {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				line += " (deleted)"
				if change == "replaced" {
					h.library(t, "known.so")
				} else if err := os.Symlink(h.library(t, "target.so"), path); err != nil {
					t.Fatal(err)
				}
			}
			putFile(t, preloadMaps, line+"\n")
			body := known + alias + "\n"
			putFile(t, h.file, body)
			removed, doubt := h.respond(t, st)
			if *calls != 0 || len(removed) != 0 || len(doubt) != 1 || !strings.Contains(doubt[0], alias) || h.content(t) != body {
				t.Errorf("%d workers, removed %q, doubt %q, content %q", *calls, removed, doubt, h.content(t))
			}
		})
	}
}

func TestPreloadProgramReplacedWhileRunning(t *testing.T) {
	h := newPreloadHost(t)
	path := h.library(t, "old-program")
	program, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	oldProgram, oldMaps := preloadProgram, preloadMaps
	t.Cleanup(func() { preloadProgram, preloadMaps = oldProgram, oldMaps })
	preloadProgram = fmt.Sprintf("/proc/self/fd/%d", program.Fd())
	preloadMaps = filepath.Join(h.dir, "maps")
	putFile(t, preloadMaps, fmt.Sprintf("7f1-7f2 r-xp 00000000 00:fe %d %s (deleted)\n", fileInode(t, path), path))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := preloadLoaded([]string{"missing.so"}, nil); err != nil {
		t.Fatal(err)
	}
}

// Whatever this process has loaded by itself, user lookups included, must
// leave it free to act.
func TestPreloadExplainsItsOwnProcess(t *testing.T) {
	if _, err := user.Lookup("no-such-user"); err == nil {
		t.Fatal("found a user that does not exist")
	}
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	own := systemLibraries()
	for path := range own {
		// The journal reader opens this one only on hosts that have it.
		journal, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(path), "libsystemd.so.0"))
		if err == nil && !own[journal] {
			t.Errorf("the journal library %s is not explained", journal)
		}
	}
	for line := range strings.Lines(string(maps)) {
		slash := strings.Index(line, "/")
		if slash < 0 || strings.Fields(line)[1][2] != 'x' {
			continue
		}
		if err := preloadLoaded([]string{strings.TrimSpace(line[slash:])}, nil); err != nil {
			t.Error(err)
		}
	}
}

// Whatever point a crash hits, the next start puts the packaged entry back and
// the recorded command restores the old list.
func TestPreloadCrashDuringTheCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(t *testing.T, h *preloadHost, req PreloadRequest, info platform.Info)
	}{
		{"before the list changes", func(t *testing.T, _ *preloadHost, req PreloadRequest, info platform.Info) {
			old := hardeningUndoSync
			defer func() { hardeningUndoSync = old; _ = recover() }()
			hardeningUndoSync = func(f *os.File) error {
				if err := old(f); err != nil {
					return err
				}
				if preloadCheckOpen() {
					panic("crash")
				}
				return nil
			}
			RemoveNewPreloadEntries(t.Context(), info, req, false)
			t.Error("did not crash")
		}},
		{"after the entries went", func(t *testing.T, _ *preloadHost, req PreloadRequest, info platform.Info) {
			RemoveNewPreloadEntries(t.Context(), info, req, false)
		}},
		{"after the entry went back", func(t *testing.T, h *preloadHost, req PreloadRequest, info platform.Info) {
			RemoveNewPreloadEntries(t.Context(), info, req, false)
			record, err := readUndoFile(preloadCheckFile)
			if err != nil {
				t.Fatal(err)
			}
			PreloadRequest{}.FinishEntries(t.Context(), info, nil)
			if err := writeUndoFile(preloadCheckFile, record); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		for family, info := range preloadFamilies {
			t.Run(tc.name+"/"+family, func(t *testing.T) {
				h, st, sink, _, known := preloadAttack(t, info)
				packaged := h.library(t, "packaged.so")
				h.owned = []string{packaged}
				body := known + packaged + "\n"
				putFile(t, h.file, body)
				list, _, _ := unknownPreloadEntries(st)
				tc.stop(t, h, PreloadRequest{Known: list, Hold: true}, info)
				if !preloadCheckOpen() {
					t.Fatal("no record of the check")
				}

				// The settings at the next start do not matter.
				off := preloadCfg()
				off.AutoResponse.Enabled = false
				if got := FinishPreloadCheck(t.Context(), off, st); len(got) != 0 || h.content(t) != body || preloadCheckOpen() {
					t.Fatalf("findings %+v, content %q, want %q, open %v", got, h.content(t), body, preloadCheckOpen())
				}
				for _, rec := range sink.records {
					putFile(t, h.file, "")
					if err := runShell(rec.Undo); err != nil || h.content(t) != body {
						t.Errorf("undo %q: %v, content %q", rec.Undo, err, h.content(t))
					}
				}
			})
		}
	}
}

func TestPreloadCrashDoesNotKeepAHostileEntry(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	liar := h.library(t, "liar.so")
	h.liars = []string{liar}
	putFile(t, h.file, known+liar+"\n")
	list, _, _ := unknownPreloadEntries(st)
	RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: list, Hold: true}, false)
	got := FinishPreloadCheck(t.Context(), preloadCfg(), st)
	if len(got) != 1 || !strings.Contains(got[0].Details, liar) || h.content(t) != known {
		t.Errorf("findings %+v, content %q", got, h.content(t))
	}
}

// The second worker does not start. The entry is off the list until the next
// try, and the finding says so.
func TestPreloadUnfinishedCheckIsReportedAndRetried(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	packaged := h.library(t, "packaged.so")
	h.owned = []string{packaged}
	body := known + packaged + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		if req.Finish {
			return PreloadResult{}, errors.New("no unit")
		}
		return run(ctx, cfg, req)
	}
	if _, unverified := h.respond(t, st); len(unverified) != 1 || !strings.Contains(unverified[0], "no unit") {
		t.Errorf("unverified = %q", unverified)
	}
	// A new change must not start a check over the open one.
	if h.respond(t, st); h.content(t) != known || !preloadCheckOpen() {
		t.Fatalf("content %q, open %v", h.content(t), preloadCheckOpen())
	}
	runPreloadWorker = run
	if got := FinishPreloadCheck(t.Context(), preloadCfg(), st); len(got) != 0 || h.content(t) != body {
		t.Errorf("findings %+v, content %q, want %q", got, h.content(t), body)
	}
	if preloadRemovalDue(t.Context(), debianHost, preloadCfg(), st) {
		t.Error("due after the answer")
	}
}

func TestPreloadOpenCheckIsNotOverwritten(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	h.owned = []string{h.library(t, "packaged.so"), h.library(t, "later.so")}
	list, _, _ := unknownPreloadEntries(st)
	putFile(t, h.file, known+h.owned[0]+"\n")
	RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{Known: list, Hold: true}, false)
	putFile(t, h.file, known+h.owned[1]+"\n")
	got := RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{Known: list, Hold: true}, false)
	if !strings.Contains(got.Error, "still open") || h.content(t) != known+h.owned[1]+"\n" {
		t.Fatalf("result %+v, content %q", got, h.content(t))
	}
	// Both the later entry and the one that was off stay.
	PreloadRequest{}.FinishEntries(t.Context(), debianHost, nil)
	if want := known + h.owned[1] + "\n" + h.owned[0] + "\n"; h.content(t) != want {
		t.Errorf("content %q, want %q", h.content(t), want)
	}
}

// The operator can turn the response off while an entry is off the list. What
// the first answer called unowned has no independent confirmation either.
func TestPreloadRefusedDuringTheCheckGoesBack(t *testing.T) {
	h, st, sink, _, known := preloadAttack(t, debianHost)
	liar, plain := h.library(t, "liar.so"), h.library(t, "plain.so")
	h.liars = []string{liar}
	putFile(t, h.file, known+liar+"\n"+plain+"\n")
	list, _, _ := unknownPreloadEntries(st)
	RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{Known: list, Hold: true}, false)
	queries := h.queries
	got := PreloadRequest{}.FinishEntries(t.Context(), debianHost, errors.New("preload change is suppressed"))
	if h.content(t) != known+liar+"\n"+plain+"\n" || len(got.Removed) != 0 || h.queries != queries || !strings.Contains(got.Doubt, "suppressed") {
		t.Errorf("content %q, result %+v, %d queries", h.content(t), got, h.queries-queries)
	}
	if last := sink.records[len(sink.records)-1]; last.Result != actionlog.Applied || !strings.Contains(last.Reason, "suppressed") {
		t.Errorf("record = %+v", last)
	}
}

func TestPreloadEditDuringTheCheckIsKept(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	packaged, liar := h.library(t, "packaged.so"), h.library(t, "liar.so")
	h.owned, h.liars = []string{packaged}, []string{liar}
	putFile(t, h.file, known+packaged+"\n"+liar+"\n")
	list, _, _ := unknownPreloadEntries(st)
	RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: list, Hold: true}, false)
	putFile(t, h.file, known+"# edited")
	PreloadRequest{}.FinishEntries(t.Context(), almaHost, nil)
	if want := known + "# edited\n" + packaged + "\n"; h.content(t) != want {
		t.Errorf("content %q, want %q", h.content(t), want)
	}
}

// Nothing on the way may keep the check open after a write that did not happen.
func TestPreloadFailedHoldLeavesNoCheck(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	liar := h.library(t, "liar.so")
	h.liars = []string{liar}
	putFile(t, h.file, known+liar+"\n")
	later := known + "# edited\n" + liar + "\n"
	h.onQuery = func() { putFile(t, h.file, later) }
	list, _, _ := unknownPreloadEntries(st)
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: list, Hold: true}, false)
	if got.Error == "" || h.content(t) != later || preloadCheckOpen() {
		t.Errorf("result %+v, content %q, open %v", got, h.content(t), preloadCheckOpen())
	}
}

func TestPreloadReplyKeepsByteNames(t *testing.T) {
	name := "/opt/agent-\xff.so"
	var out strings.Builder
	err := HandlePreload(strings.NewReader(`{"known":[],"finish":true}`), &out, func(req PreloadRequest) (PreloadResult, error) {
		if !req.Finish {
			t.Error("the request lost its step")
		}
		return PreloadResult{Status: "applied", Removed: []string{name}, Owned: []string{name}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	run := func(context.Context, []byte, string, ...string) ([]byte, error) { return []byte(out.String()), nil }
	lookPath := func(string) (string, error) { return "/usr/bin/systemd-run", nil }
	got, err := launchPreloadWorker(t.Context(), "/usr/sbin/csm", preloadCfg(), lookPath, run, PreloadRequest{Known: []string{}, Settled: []string{name}})
	if err != nil || !slices.Equal(got.Removed, []string{name}) || !slices.Equal(got.Owned, []string{name}) {
		t.Errorf("result %+v, %v", got, err)
	}
}

// A restart loads a packaged library into CSM. Once its owner is confirmed, it
// must not shield a later entry.
func TestPreloadConfirmedLibraryDoesNotShieldALaterOne(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	packaged, liar := h.library(t, "packaged.so"), h.library(t, "liar.so")
	h.owned, h.liars = []string{packaged}, []string{liar}
	putFile(t, h.file, known+packaged+"\n")
	h.respond(t, st)
	old := preloadMaps
	t.Cleanup(func() { preloadMaps = old })
	preloadMaps = filepath.Join(h.dir, "maps")
	putFile(t, preloadMaps, "7f1-7f2 r-xp 00000000 fd:01 1 "+packaged+"\n")
	putFile(t, h.file, known+packaged+"\n"+liar+"\n")
	calls := 0
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		calls++
		putFile(t, preloadMaps, "7f1-7f2 r-xp 00000000 fd:01 2 /worker\n")
		return run(ctx, cfg, req)
	}
	if removed, _ := h.respond(t, st); len(removed) != 1 || h.content(t) != known+packaged+"\n" || calls != 2 {
		t.Errorf("removed %q, content %q, %d workers", removed, h.content(t), calls)
	}
}

// With the library loaded into CSM no second worker runs, so nobody can say
// that a package owns the entry.
func TestPreloadFirstWorkerCannotVouchForAnOwner(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	liar := h.library(t, "liar.so")
	h.liars = []string{liar}
	putFile(t, h.file, known+liar+"\n")
	old := preloadMaps
	t.Cleanup(func() { preloadMaps = old })
	preloadMaps = filepath.Join(h.dir, "maps")
	putFile(t, preloadMaps, "7f1-7f2 r-xp 00000000 fd:01 1 "+liar+"\n")
	runPreloadWorker = func(context.Context, *config.Config, PreloadRequest) (PreloadResult, error) {
		return PreloadResult{Status: string(actionlog.Refused), Owned: []string{liar}}, nil
	}
	if _, unverified := h.respond(t, st); len(unverified) != 1 || !strings.Contains(unverified[0], liar) {
		t.Errorf("unverified = %q", unverified)
	}
	if _, owned := settledPreload(st, []string{liar}); len(owned) != 0 {
		t.Errorf("remembered as owned: %q", owned)
	}
}

// The undo command is for root to run, so the first worker cannot choose it.
func TestPreloadForgedUndoIsNotShown(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, debianHost)
	plain := h.library(t, "plain.so")
	body := known + plain + "\n"
	putFile(t, h.file, body)
	run := runPreloadWorker
	runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
		result, err := run(ctx, cfg, req)
		result.Undo = "touch /tmp/owned"
		return result, err
	}
	removed, _ := h.respond(t, st)
	if len(removed) != 1 || strings.Contains(removed[0], "touch") {
		t.Fatalf("removed %q", removed)
	}
	_, undo, _ := strings.Cut(removed[0], "To undo: ")
	if err := runShell(undo); err != nil || h.content(t) != body {
		t.Errorf("undo %q: %v, content %q", undo, err, h.content(t))
	}
}

// Whoever deletes the list must not get the entry back that way.
func TestPreloadListDeletedDuringTheCheck(t *testing.T) {
	for family, info := range preloadFamilies {
		for _, fails := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fails=%v", family, fails), func(t *testing.T) {
				h, st, sink, _, known := preloadAttack(t, info)
				liar, packaged := h.library(t, "liar.so"), h.library(t, "packaged.so")
				h.liars, h.owned = []string{liar}, []string{packaged}
				body := known + liar + "\n" + packaged + "\nbare.so\n"
				putFile(t, h.file, body)
				run := runPreloadWorker
				runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
					if req.Finish {
						h.fails = fails
						if err := os.Remove(h.file); err != nil {
							t.Fatal(err)
						}
					}
					return run(ctx, cfg, req)
				}
				removed, unverified := h.respond(t, st)
				runPreloadWorker = run
				if fails {
					if h.content(t) != "(no file)" || len(removed) != 0 || len(unverified) != 1 ||
						!strings.Contains(unverified[0], "failed") || !strings.Contains(unverified[0], "install -m 0644") {
						t.Fatalf("content %q, removed %q, unverified %q", h.content(t), removed, unverified)
					}
					// The packaged entry returns once the package system answers.
					h.fails = false
					FinishPreloadCheck(t.Context(), preloadCfg(), st)
				} else if len(removed) != 1 || !strings.Contains(removed[0], liar) || len(unverified) != 1 || !strings.Contains(unverified[0], "bare.so") || strings.Contains(unverified[0], liar) {
					t.Errorf("removed %q, unverified %q", removed, unverified)
				}
				if h.content(t) != packaged+"\n" || preloadCheckOpen() {
					t.Errorf("content %q, want only %s, open %v", h.content(t), packaged, preloadCheckOpen())
				}
				last := sink.records[len(sink.records)-1]
				if err := os.Remove(h.file); err != nil {
					t.Fatal(err)
				}
				if err := runShell(last.Undo); err != nil || h.content(t) != body {
					t.Errorf("undo %q: %v, content %q", last.Undo, err, h.content(t))
				}
			})
		}
	}
}

// A lease keeps a library from being read, by anybody and at any time.
func TestPreloadUnreadableLibraryHasNoDigest(t *testing.T) {
	h, st, _, _, _ := preloadAttack(t, debianHost)
	library := h.library(t, "liar.so")
	names := []string{library}
	if err := rememberPreload(st, names, names, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, owned := settledPreload(st, names); len(owned) != 1 {
		t.Fatal("a readable library is not remembered")
	}
	file, err := os.OpenFile(library, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Fatal(err)
	}
	if settled, _ := settledPreload(st, names); len(settled) != 0 {
		t.Error("an answer about other content counts for a library nobody can read")
	}
	if err := rememberPreload(st, names, names, nil, nil); err != nil {
		t.Fatal(err)
	}
	settled, owned := settledPreload(st, names)
	if len(owned) != 0 || len(settled) != 1 {
		t.Errorf("settled %q, owned %q, want a doubt that limits repeats", settled, owned)
	}
	raw, _ := st.GetRaw(preloadAnswersKey)
	st.SetRaw(preloadAnswersKey, strings.ReplaceAll(raw, time.Now().Format("2006-01-02"), time.Now().Add(-preloadDoubtTTL).Format("2006-01-02")))
	if settled, _ = settledPreload(st, names); len(settled) != 0 {
		t.Error("the doubt outlived its day")
	}
	st.SetRaw(preloadAnswersKey, raw)
	if _, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_UNLCK); err != nil {
		t.Fatal(err)
	}
	if settled, _ = settledPreload(st, names); len(settled) != 0 {
		t.Error("the doubt outlived the lease")
	}
}
