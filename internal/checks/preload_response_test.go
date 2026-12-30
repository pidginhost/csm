//go:build linux

package checks

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// preloadHost is a host with its own preload file, libraries and package
// system.
type preloadHost struct {
	dir, file string
	owned     []string // paths the package system lists
	diverted  []string // paths an administrator diverted with dpkg-divert
	broken    bool     // the package database has lost its records
	fails     bool     // the package system does not answer
	liars     []string // libraries that name an owner for themselves while they are on the list
	queries   int
	onQuery   func()
}

func newPreloadHost(t *testing.T) *preloadHost {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &preloadHost{dir: dir, file: filepath.Join(dir, "etc", "ld.so.preload")}
	if err := os.Mkdir(filepath.Dir(h.file), 0o700); err != nil {
		t.Fatal(err)
	}
	oldFile, oldDir, oldOwner := preloadFile, hardeningUndoDir, hardeningUndoOwner
	preloadFile, hardeningUndoDir, hardeningUndoOwner = h.file, filepath.Join(t.TempDir(), "undo"), os.Getuid()
	t.Cleanup(func() { preloadFile, hardeningUndoDir, hardeningUndoOwner = oldFile, oldDir, oldOwner })
	withMockCmd(t, &mockCmd{runContextStdout: h.query})
	return h
}

// query answers as rpm and dpkg-query were seen to answer.
func (h *preloadHost) query(_ context.Context, name string, args ...string) ([]byte, error) {
	h.queries++
	if h.onQuery != nil {
		h.onQuery()
	}
	if h.fails {
		return nil, errors.New("the database is locked")
	}
	var out, diagnostics strings.Builder
	missing := false
	list, _ := os.ReadFile(h.file)
	loaded := preloadEntries(list)
	for _, arg := range args {
		if !strings.HasPrefix(arg, "/") {
			continue
		}
		path := strings.ReplaceAll(arg, `\`, "")
		// dpkg-query reads an unescaped bracket or star as a pattern.
		answers := name == "rpm" || path != arg || !strings.ContainsAny(arg, "[*?")
		owned := !h.broken && answers && (path == packageQueryControl || slices.Contains(h.owned, path) ||
			slices.Contains(h.liars, path) && slices.Contains(loaded, path))
		missing = missing || !owned
		if name != "rpm" && slices.Contains(h.diverted, path) {
			out.WriteString("local diversion from: " + path + "\nlocal diversion to: " + path + ".distrib\n")
			out.WriteString("diversion by pkg from: " + path + "\ndiversion by pkg to: " + path + ".distrib\n")
		}
		switch {
		case name == "rpm" && owned:
			out.WriteString("pkg\n")
		case name == "rpm":
			out.WriteString("file " + path + " is not owned by any package\n")
		case owned:
			out.WriteString("pkg:amd64, other: " + path + "\n")
		default:
			if !slices.Contains(h.diverted, path) {
				diagnostics.WriteString("dpkg-query: no path found matching pattern " + arg + "\n")
			}
		}
	}
	if name == "rpm" && missing || diagnostics.Len() > 0 {
		var exit *exec.ExitError
		err := exitStatus(1)
		if errors.As(err, &exit) {
			exit.Stderr = []byte(diagnostics.String())
		}
		return []byte(out.String()), err
	}
	return []byte(out.String()), nil
}

func runShell(command string) error { return exec.Command("sh", "-c", command).Run() }

func (h *preloadHost) library(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(h.dir, name)
	putFile(t, path, "\x7fELF")
	return path
}

func (h *preloadHost) content(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(h.file)
	if errors.Is(err, os.ErrNotExist) {
		return "(no file)"
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The loader separates names by white space and colons, drops comments and
// stops a name at a NUL.
func TestPreloadEntriesReadsLikeTheLoader(t *testing.T) {
	got := preloadEntries([]byte("/a.so:/b.so\t/c.so\n# /d.so /e.so\n/f.so#x\n\n  /g.so\x00/h.so"))
	if want := []string{"/a.so", "/b.so", "/c.so", "/f.so", "/g.so", "/h.so"}; !slices.Equal(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestRemoveNewPreloadEntries(t *testing.T) {
	for _, tc := range []struct {
		name string
		// "K" is a known library, "N" and "M" new ones that no package owns,
		// "P" one that a package owns.
		before, after string
		removed       int
		status        actionlog.Result
		setup         func(*preloadHost)
	}{
		{name: "only entry", before: "N\n", after: "(no file)", removed: 1, status: actionlog.Applied},
		{name: "beside a known entry", before: "# kept\nK\nN\n", after: "# kept\nK\n", removed: 1, status: actionlog.Applied},
		{name: "on one line", before: "K:N M\n", after: "K\n", removed: 2, status: actionlog.Applied},
		{name: "listed twice", before: "N N\nK\n", after: "K\n", removed: 1, status: actionlog.Applied},
		{name: "known", before: "K\n", after: "K\n", status: preloadUnchanged},
		{name: "packaged", before: "P\n", after: "P\n", status: actionlog.Refused},
		{name: "packaged and not", before: "P\nN\n", after: "P\n", removed: 1, status: actionlog.Applied},
		{name: "bare name", before: "lib.so\n", after: "lib.so\n", status: actionlog.Refused},
		{name: "loader variable", before: "/usr/$LIB/x.so\n", after: "/usr/$LIB/x.so\n", status: actionlog.Refused},
		{name: "no such file", before: "/nonexistent/x.so\n", after: "/nonexistent/x.so\n", status: actionlog.Refused},
		{name: "database without records", before: "N\n", after: "N\n", status: actionlog.Refused, setup: func(h *preloadHost) { h.broken = true }},
		{name: "database fails", before: "N\n", after: "N\n", status: actionlog.Refused, setup: func(h *preloadHost) { h.fails = true }},
	} {
		for family, info := range map[string]platform.Info{"rpm": almaHost, "dpkg": debianHost} {
			t.Run(tc.name+"/"+family, func(t *testing.T) {
				h, sink := newPreloadHost(t), captureActions(t)
				known := h.library(t, "known.so")
				h.owned = []string{h.library(t, "packaged.so")}
				names := strings.NewReplacer("K", known, "N", h.library(t, "new.so"), "M", h.library(t, "m[o]re*.so"), "P", h.owned[0])
				before, after := names.Replace(tc.before), names.Replace(tc.after)
				putFile(t, h.file, before)
				if tc.setup != nil {
					tc.setup(h)
				}
				req := PreloadRequest{Known: []string{known}, FindingID: "0011aabb"}

				if preview := RemoveNewPreloadEntries(t.Context(), info, req, true); h.content(t) != before || len(preview.Removed) != 0 {
					t.Fatalf("dry run changed the host: %+v", preview)
				}
				sink.records = nil
				got := RemoveNewPreloadEntries(t.Context(), info, req, false)
				if strings.TrimRight(h.content(t), " \n") != strings.TrimRight(after, " \n") || len(got.Removed) != tc.removed || got.Status != string(tc.status) {
					t.Fatalf("content %q, result %+v; want %q, %d removed, %s", h.content(t), got, after, tc.removed, tc.status)
				}
				if tc.status == preloadUnchanged {
					if len(sink.records) != 0 {
						t.Errorf("records = %+v, want none", sink.records)
					}
					return
				}
				if len(sink.records) != 1 || sink.records[0].Result != tc.status || sink.records[0].FindingID != "0011aabb" || sink.records[0].Target != h.file {
					t.Fatalf("records = %+v", sink.records)
				}
				if tc.status != actionlog.Applied {
					if sink.records[0].Error == "" || sink.records[0].Undo != "" {
						t.Errorf("record = %+v, want a reason and no undo", sink.records[0])
					}
					return
				}
				// The recorded command puts the exact bytes back.
				if err := runShell(sink.records[0].Undo); err != nil || h.content(t) != before {
					t.Errorf("undo %q: %v, content %q, want %q", sink.records[0].Undo, err, h.content(t), before)
				}
				for _, name := range got.Removed {
					if _, err := os.Stat(name); err != nil {
						t.Errorf("the library is evidence and must stay: %v", err)
					}
				}
			})
		}
	}
}

// Debian lists a file below /lib or /usr/lib depending on the release, while
// one of them is a link to the other.
func TestPreloadOwnerIsFoundUnderEitherSpelling(t *testing.T) {
	h := newPreloadHost(t)
	h.mergeUsr(t, "lib/x86_64-linux-gnu/a.so", "lib/x86_64-linux-gnu/b.so", "lib/x86_64-linux-gnu/c.so")
	h.owned = []string{"/lib/x86_64-linux-gnu/a.so", "/usr/lib/x86_64-linux-gnu/b.so"}
	paths := []string{"/usr/lib/x86_64-linux-gnu/a.so", "/lib/x86_64-linux-gnu/b.so", "/usr/lib/x86_64-linux-gnu/c.so"}
	unowned, err := new(preloadPlan).unpackagedFiles(t.Context(), debianHost, paths)
	if err != nil || !slices.Equal(unowned, paths[2:]) {
		t.Errorf("unowned = %v, %v; want only %v", unowned, err, paths[2:])
	}
	if _, err := new(preloadPlan).unpackagedFiles(t.Context(), platform.Info{OS: platform.OSUnknown}, paths); err == nil {
		t.Error("a host without a known package system says nothing about ownership")
	}
}

// Any root process can divert any path, so a diversion is no owner.
func TestPreloadDivertedLibraryHasNoOwner(t *testing.T) {
	h := newPreloadHost(t)
	h.owned, h.diverted = []string{"/opt/x/shipped.so"}, []string{"/opt/x/shipped.so", "/opt/x/new.so"}
	unowned, err := new(preloadPlan).unpackagedFiles(t.Context(), debianHost, slices.Clone(h.diverted))
	if err != nil || !slices.Equal(unowned, []string{"/opt/x/new.so"}) {
		t.Errorf("unowned = %v, %v; want only the file no package lists", unowned, err)
	}
}

func TestPreloadPackagedPathWithPatternCharacters(t *testing.T) {
	h := newPreloadHost(t)
	h.owned = []string{"/opt/x/a[1]*.so"}
	for _, info := range []platform.Info{almaHost, debianHost} {
		if unowned, err := new(preloadPlan).unpackagedFiles(t.Context(), info, slices.Clone(h.owned)); err != nil || len(unowned) != 0 {
			t.Errorf("%s: unowned = %v, %v; want none", info.OS, unowned, err)
		}
	}
}

// The loader expands $LIB, so a file whose name holds those very characters
// is not the one it loads.
func TestPreloadLoaderVariableIsNotAPath(t *testing.T) {
	h := newPreloadHost(t)
	body := h.library(t, "$LIB/x.so") + "\n"
	putFile(t, h.file, body)
	if got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false); len(got.Removed) != 0 || h.content(t) != body {
		t.Errorf("result %+v, content %q", got, h.content(t))
	}
}

// Whoever could write the old file must not be able to write the new one.
func TestPreloadReplacementIsWritableByRootOnly(t *testing.T) {
	h := newPreloadHost(t)
	known := h.library(t, "known.so")
	putFile(t, h.file, known+"\n"+h.library(t, "new.so")+"\n")
	if err := os.Chmod(h.file, 0o666); err != nil { // #nosec G302 -- the mode under test.
		t.Fatal(err)
	}
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: []string{known}}, false)
	if mode := fileMode(t, h.file); len(got.Removed) != 1 || mode != 0o644 {
		t.Errorf("result %+v, mode %v, want 0644", got, mode)
	}
}

// A library reached through a link belongs to the package that owns either
// name.
func TestPreloadLinkedLibraryKeepsItsOwner(t *testing.T) {
	h := newPreloadHost(t)
	h.owned = []string{h.library(t, "real.so.1")}
	link := filepath.Join(h.dir, "link.so")
	if err := os.Symlink("real.so.1", link); err != nil {
		t.Fatal(err)
	}
	putFile(t, h.file, link+"\n")
	if got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false); len(got.Removed) != 0 || h.content(t) != link+"\n" {
		t.Errorf("removed a packaged library: %+v", got)
	}
}

// A link in place of the file is a cheap way around a rewrite. The link goes,
// and the file it leads to is somebody else's.
func TestPreloadFileBehindALink(t *testing.T) {
	for _, hard := range []bool{false, true} {
		h, sink := newPreloadHost(t), captureActions(t)
		elsewhere := filepath.Join(h.dir, "elsewhere")
		body := h.library(t, "new.so") + "\n"
		putFile(t, elsewhere, body)
		link := os.Symlink
		if hard {
			link = os.Link
		}
		if err := link(elsewhere, h.file); err != nil {
			t.Fatal(err)
		}
		got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
		data, _ := os.ReadFile(elsewhere)
		if len(got.Removed) != 1 || h.content(t) != "(no file)" || string(data) != body {
			t.Errorf("hard=%v: result %+v, content %q, other file %q", hard, got, h.content(t), data)
		}
		if err := runShell(sink.records[0].Undo); err != nil || h.content(t) != body {
			t.Errorf("hard=%v: undo: %v, content %q", hard, err, h.content(t))
		}
	}
}

// What the packages said is about the entries that were read. A file that
// changed meanwhile stays, and the next finding looks at it again.
func TestPreloadChangedDuringTheCheckStays(t *testing.T) {
	for _, how := range []string{"written", "replaced"} {
		t.Run(how, func(t *testing.T) {
			h, sink := newPreloadHost(t), captureActions(t)
			putFile(t, h.file, h.library(t, "new.so")+"\n")
			later := h.library(t, "later.so") + "\n"
			h.onQuery = func() {
				if how == "written" {
					putFile(t, h.file, later)
					return
				}
				putFile(t, h.file+".new", later)
				if err := os.Rename(h.file+".new", h.file); err != nil {
					t.Error(err)
				}
			}
			got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
			if h.content(t) != later || len(got.Removed) != 0 || len(sink.records) != 1 || sink.records[0].Result == actionlog.Applied {
				t.Errorf("content %q, result %+v, records %+v", h.content(t), got, sink.records)
			}
			entries, err := os.ReadDir(h.dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".") {
					t.Errorf("staging file left behind: %s", e.Name())
				}
			}
		})
	}
}

// Without the copy there is no undo, so nothing changes.
func TestPreloadStaysWhenTheCopyFails(t *testing.T) {
	h := newPreloadHost(t)
	body := h.library(t, "new.so") + "\n"
	putFile(t, h.file, body)
	putFile(t, hardeningUndoDir, "not a directory")
	if got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false); h.content(t) != body || len(got.Removed) != 0 || got.Error == "" {
		t.Errorf("content %q, result %+v", h.content(t), got)
	}
}

func preloadCfg() *config.Config {
	cfg := &config.Config{ConfigFile: "/etc/csm/csm.yaml"}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
	live := false
	cfg.AutoResponse.DryRun = &live
	return cfg
}

// stubPreloadWorker runs the worker's part in this process.
func stubPreloadWorker(t *testing.T) *int { return stubPreloadWorkerOn(t, almaHost) }

func stubPreloadWorkerOn(t *testing.T, info platform.Info) *int {
	t.Helper()
	calls, old := 0, runPreloadWorker
	runPreloadWorker = func(ctx context.Context, _ *config.Config, req PreloadRequest) (PreloadResult, error) {
		calls++
		var result PreloadResult
		if req.Finish {
			result = req.FinishEntries(ctx, info, nil)
		} else {
			result = RemoveNewPreloadEntries(ctx, info, req, false)
		}
		// A watcher can look before the answer arrives.
		if _, err := os.Stat(preloadFile); err == nil && result.Status == string(actionlog.Applied) && !result.Unwritten {
			if f, report := EvaluateSensitiveFileAppearance(preloadFile); report {
				t.Errorf("own write reported: %+v", f)
			}
		}
		// In production the two processes do not share the ledger.
		// The daemon must use the identity in the reply.
		if !result.Unwritten {
			forgetSelfWrites(preloadFile)
		}
		return result, nil
	}
	t.Cleanup(func() { runPreloadWorker = old })
	return &calls
}

func preloadFinding(path string) alert.Finding {
	return alert.Finding{Check: "sensitive_file_modified", FilePath: path, Severity: alert.High, Message: "changed"}
}

func TestPreloadResponseTakesOnlyWhatWasAdded(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	captureActions(t)
	calls := stubPreloadWorker(t)
	old, fresh := h.library(t, "old.so"), h.library(t, "new.so")
	putFile(t, h.file, old+"\n")
	if got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)); len(got) != 0 || *calls != 0 {
		t.Fatalf("acted before anything was recorded: %+v", got)
	}
	RecordPreloadEntries(st)
	putFile(t, h.file, old+"\n"+fresh+"\n")
	RecordPreloadEntries(st) // a restart must not accept what was added since
	got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file))
	if len(got) != 1 || got[0].Check != "auto_response" || !strings.Contains(got[0].Message, fresh) || !strings.Contains(got[0].Details, "install -m 0644") {
		t.Fatalf("actions = %+v", got)
	}
	if strings.TrimSpace(h.content(t)) != old {
		t.Errorf("content = %q, want only %s", h.content(t), old)
	}
	// CSM's own write is no new change of the file.
	if f, report := EvaluateSensitiveFileAppearance(h.file); report {
		t.Errorf("own write reported: %+v", f)
	}
	if again := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)); len(again) != 0 || *calls != 2 {
		t.Errorf("nothing new, but the worker ran again: %+v", again)
	}
}

// The periodic scan compares with what it saw last. CSM's own removal is no
// change, and the same entry coming back is one.
func TestPreloadEntryThatComesBackIsReportedAgain(t *testing.T) {
	for name, known := range map[string]bool{"file removed": false, "file kept": true} {
		t.Run(name, func(t *testing.T) {
			h, st := newPreloadHost(t), newTestStore(t)
			captureActions(t)
			stubPreloadWorker(t)
			poll := func() (reports int) {
				pollRootPersistence(st, []string{h.file}, true, func(f alert.Finding, _ string) bool {
					if f.FilePath == h.file {
						reports++
					}
					return true
				})
				return reports
			}
			before := ""
			if known {
				before = h.library(t, "known.so") + "\n"
				putFile(t, h.file, before)
			}
			poll()
			RecordPreloadEntries(st)
			body := before + h.library(t, "new.so") + "\n"
			for round := range 2 {
				// The second time it returns before the scan saw the removal.
				putFile(t, h.file, body)
				if got := poll(); got != 1 {
					t.Fatalf("round %d: %d findings for the entry, want 1", round, got)
				}
				if got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)); len(got) != 1 {
					t.Fatalf("round %d: actions = %+v", round, got)
				}
			}
			if got := poll(); got != 0 {
				t.Errorf("CSM's own removal raised %d findings", got)
			}
		})
	}
}

// A refused entry is looked at again: its library can appear later.
func TestPreloadEntryWhoseLibraryAppearsLater(t *testing.T) {
	h, st, sink := newPreloadHost(t), newTestStore(t), captureActions(t)
	calls := stubPreloadWorker(t)
	RecordPreloadEntries(st)
	later := filepath.Join(h.dir, "later.so")
	putFile(t, h.file, later+"\n")
	if got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)); len(got) != 0 || *calls != 1 {
		t.Fatalf("actions = %+v, %d calls", got, *calls)
	}
	refusals := len(sink.records)
	for range 3 {
		if due, paused := preloadRemovalDue(t.Context(), almaHost, preloadCfg(), st); due || paused != nil {
			t.Fatal("due although nothing can be decided yet")
		}
	}
	if len(sink.records) != refusals {
		t.Errorf("looking again wrote %d records", len(sink.records)-refusals)
	}
	h.library(t, "later.so")
	if due, paused := preloadRemovalDue(t.Context(), almaHost, preloadCfg(), st); !due || paused != nil {
		t.Fatal("not due although no package owns the library")
	}
	h.owned = []string{later}
	if due, paused := preloadRemovalDue(t.Context(), almaHost, preloadCfg(), st); !due || paused != nil {
		t.Error("the library was believed when it named its own owner")
	}
	if got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)); len(got) != 0 || h.content(t) != later+"\n" {
		t.Errorf("actions = %+v, content %q", got, h.content(t))
	}
	if due, paused := preloadRemovalDue(t.Context(), almaHost, preloadCfg(), st); due || paused != nil {
		t.Error("due although a package owns the library")
	}
	h.owned = nil
	for name, set := range map[string]func(*config.Config){
		"off":     func(c *config.Config) { c.AutoResponse.Enabled = false },
		"dry run": func(c *config.Config) { c.AutoResponse.DryRun = nil },
	} {
		cfg := preloadCfg()
		set(cfg)
		if due, paused := preloadRemovalDue(t.Context(), almaHost, cfg, st); due || paused != nil {
			t.Errorf("due with the response %s", name)
		}
	}
	AcceptPreloadEntries(st)
	if due, paused := preloadRemovalDue(t.Context(), almaHost, preloadCfg(), st); due || paused != nil {
		t.Error("due although the entry was accepted")
	}
}

func TestPreloadResponseFollowsTheSwitches(t *testing.T) {
	for name, tc := range map[string]struct {
		set     func(*config.Config)
		enabled bool
	}{
		"off":           {set: func(c *config.Config) { c.AutoResponse.Enabled = false }},
		"no quarantine": {set: func(c *config.Config) { c.AutoResponse.QuarantineFiles = false }},
		"observe":       {set: func(c *config.Config) { c.Mode = "observe" }},
		"dry run":       {set: func(c *config.Config) { c.AutoResponse.DryRun = nil }, enabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, st, sink := newPreloadHost(t), newTestStore(t), captureActions(t)
			calls := stubPreloadWorker(t)
			RecordPreloadEntries(st)
			body := h.library(t, "new.so") + "\n"
			putFile(t, h.file, body)
			cfg := preloadCfg()
			tc.set(cfg)
			if got := PreloadRemovalEnabled(cfg); got != tc.enabled {
				t.Fatalf("enabled = %v, want %v", got, tc.enabled)
			}
			if got := RespondToPreload(t.Context(), cfg, st, preloadFinding(h.file)); len(got) != 0 || *calls != 0 || h.content(t) != body {
				t.Errorf("actions %+v, %d worker calls, content %q", got, *calls, h.content(t))
			}
			if previewed := len(sink.records) == 1 && sink.records[0].Result == actionlog.DryRun; previewed != tc.enabled {
				t.Errorf("records = %+v", sink.records)
			}
		})
	}
}

// An entry that was reported and left while the response was off is not new
// once the operator turns the response on.
func TestAcceptedPreloadEntryStays(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	captureActions(t)
	stubPreloadWorker(t)
	RecordPreloadEntries(st)
	kept := h.library(t, "agent.so")
	putFile(t, h.file, kept+"\n")
	AcceptPreloadEntries(st)
	putFile(t, h.file, kept+"\n"+h.library(t, "new.so")+"\n")
	if got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)); len(got) != 1 || strings.TrimSpace(h.content(t)) != kept {
		t.Errorf("actions %+v, content %q, want only %s left", got, h.content(t), kept)
	}
}

func TestPreloadWorkerFailureIsRecorded(t *testing.T) {
	h, st, sink := newPreloadHost(t), newTestStore(t), captureActions(t)
	RecordPreloadEntries(st)
	body := h.library(t, "new.so") + "\n"
	putFile(t, h.file, body)
	old := runPreloadWorker
	runPreloadWorker = func(context.Context, *config.Config, PreloadRequest) (PreloadResult, error) {
		return PreloadResult{}, errors.New("systemd-run is missing")
	}
	t.Cleanup(func() { runPreloadWorker = old })
	got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file))
	if len(got) != 1 || got[0].Check == "auto_response" || !strings.Contains(got[0].Details, "failed without a trusted reply") || strings.Contains(got[0].Details, "systemd-run is missing") || h.content(t) != body {
		t.Errorf("findings = %+v, want one that says the owner is not verified", got)
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.Failed || !strings.Contains(sink.records[0].Error, "not confirmed") {
		t.Errorf("records = %+v", sink.records)
	}
}

func TestPreloadWorkerRunsOutsideSandbox(t *testing.T) {
	var argv []string
	var sent []byte
	run := func(_ context.Context, input []byte, name string, args ...string) ([]byte, error) {
		if args[len(args)-1] == "/bin/true" {
			return nil, nil
		}
		argv, sent = append([]string{name}, args...), input
		return json.Marshal(PreloadResult{Status: "applied", Removed: []string{"/x.so"}})
	}
	lookPath := func(string) (string, error) { return "/usr/bin/systemd-run", nil }
	got, err := launchPreloadWorker(t.Context(), "/usr/sbin/csm", preloadCfg(), lookPath, run, PreloadRequest{RulesDir: t.TempDir(), Known: []string{"/k.so"}, FindingID: "0011aabb"})
	if err != nil || got.Status != "applied" {
		t.Fatalf("result=%+v err=%v", got, err)
	}
	if tail := argv[slices.Index(argv, "--")+1:]; !slices.Equal(tail, []string{"/usr/sbin/csm", "preload-worker", "--config", "/etc/csm/csm.yaml"}) {
		t.Errorf("argv = %v", argv)
	}
	if want := `{"known":["/k.so"],"finding_id":"0011aabb"}`; string(sent) != want {
		t.Errorf("request = %s, want %s", sent, want)
	}
}

func TestHandlePreloadRefusesBadRequests(t *testing.T) {
	for _, body := range []string{"", "[]", `{"known":[],"path":"/etc/passwd"}`, `{"known":[],"RulesDir":"/tmp"}`, `{"known":[],"rules_dir":"/tmp"}`, `{"finding_id":"../x"}`, `{"known":["` + strings.Repeat("a", preloadSizeLimit) + `"]}`} {
		err := HandlePreload(strings.NewReader(body), &strings.Builder{}, func(PreloadRequest) (PreloadResult, error) {
			t.Errorf("ran for %.40q", body)
			return PreloadResult{}, nil
		})
		if err == nil {
			t.Errorf("%.40q accepted", body)
		}
	}
}

// The baseline scan records the entries again.
func TestBaselineRecordsPreloadEntries(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	st.SetRaw(preloadEntriesKey, `["/gone.so"]`)
	putFile(t, h.file, "/k.so\n")
	RecordPreloadEntries(st)
	if raw, _ := st.GetRaw(preloadEntriesKey); raw != `["/gone.so"]` {
		t.Errorf("a restart changed the record: %s", raw)
	}
}
