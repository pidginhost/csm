//go:build linux

package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
)

func TestPreloadIncompleteOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		exit      int
	}{
		{"partial", "pkg: /etc/ld.so.conf\n", 1},
		{"error", "pkg: /etc/ld.so.conf\n", 2},
		{"missing owner", "pkg: /etc/ld.so.conf\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPreloadHost(t)
			body := h.library(t, "agent.so") + "\n"
			putFile(t, h.file, body)
			withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return []byte(tc.out), exitStatus(tc.exit) }})
			got := RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{}, false)
			if got.Status != string(actionlog.Refused) || h.content(t) != body {
				t.Errorf("incomplete query led to %+v, file %q", got, h.content(t))
			}
		})
	}
}

func TestPreloadChangedTargetsStay(t *testing.T) {
	for _, what := range []string{"library", "preload link", "library link"} {
		t.Run(what, func(t *testing.T) {
			h := newPreloadHost(t)
			path := h.library(t, "agent.so")
			target := filepath.Join(h.dir, "list")
			switch what {
			case "preload link":
				if err := os.Symlink(target, h.file); err != nil {
					t.Fatal(err)
				}
			case "library link":
				if err := os.Symlink(path, target); err != nil {
					t.Fatal(err)
				}
				path = target
			}
			body := path + "\n"
			putFile(t, h.file, body)
			h.onQuery = func() {
				h.onQuery = nil
				replacement := h.library(t, "replacement.so")
				dest := path
				if what == "preload link" {
					dest = target
					body = "/other.so\n"
					putFile(t, replacement, body)
				}
				if err := os.Rename(replacement, dest); err != nil {
					t.Fatal(err)
				}
			}
			got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
			if len(got.Removed) != 0 || h.content(t) != body {
				t.Errorf("changed %s: %+v, file %q", what, got, h.content(t))
			}
		})
	}
}

func TestPreloadDryRunAcceptsSnapshotOnly(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	captureActions(t)
	stubPreloadWorker(t)
	RecordPreloadEntries(st)
	before := h.library(t, "agent.so") + "\n"
	putFile(t, h.file, before)
	cfg := preloadCfg()
	cfg.AutoResponse.DryRun = nil
	later := h.library(t, "later.so")
	h.onQuery = func() { putFile(t, h.file, before+later+"\n"); h.onQuery = nil }
	RespondToPreload(t.Context(), cfg, st, preloadFinding(h.file))
	got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file))
	if len(got) != 1 || !strings.Contains(got[0].Message, later) || h.content(t) != before {
		t.Errorf("actions %+v, file %q", got, h.content(t))
	}
}

func TestPreloadForeignWriteBeforeReply(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	captureActions(t)
	known := h.library(t, "known.so") + "\n"
	putFile(t, h.file, known)
	RecordPreloadEntries(st)
	putFile(t, h.file, known+h.library(t, "new.so")+"\n")
	old := runPreloadWorker
	t.Cleanup(func() { runPreloadWorker = old })
	runPreloadWorker = func(ctx context.Context, _ *config.Config, req PreloadRequest) (PreloadResult, error) {
		result := RemoveNewPreloadEntries(ctx, almaHost, req, false)
		putFile(t, h.file+".new", known)
		if err := os.Rename(h.file+".new", h.file); err != nil {
			t.Fatal(err)
		}
		return result, nil
	}
	if got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)); len(got) != 1 {
		t.Fatalf("actions %+v", got)
	}
	if _, report := EvaluateSensitiveFileAppearance(h.file); !report {
		t.Error("another writer's file was recorded as CSM's own")
	}
}

func TestPreloadInvalidRecordIsNotAnEmptySet(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	calls := stubPreloadWorker(t)
	st.SetRaw(preloadEntriesKey, "null")
	body := h.library(t, "agent.so") + "\n"
	putFile(t, h.file, body)
	RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file))
	if *calls != 0 || h.content(t) != body {
		t.Errorf("%d worker calls, file %q", *calls, h.content(t))
	}
}

func TestPreloadRetainsNonSeparatorBytes(t *testing.T) {
	h := newPreloadHost(t)
	body := "\r\n" + h.library(t, "new.so") + "\n"
	putFile(t, h.file, body)
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
	if len(got.Removed) != 1 || h.content(t) != "\r\n" {
		t.Errorf("result %+v, file %q", got, h.content(t))
	}
}

func TestPreloadConcurrentWriters(t *testing.T) {
	for _, second := range []bool{false, true} {
		t.Run(fmt.Sprintf("second=%v", second), func(t *testing.T) {
			h := newPreloadHost(t)
			known := h.library(t, "agent.so")
			putFile(t, h.file, known+"\n"+h.library(t, "new.so")+"\n")
			old := exchangeLoaderFile
			t.Cleanup(func() { exchangeLoaderFile = old })
			install := func(text string) {
				putFile(t, h.file+".new", text)
				if err := os.Rename(h.file+".new", h.file); err != nil {
					t.Fatal(err)
				}
			}
			exchangeLoaderFile = func(src *safepath.Dir, from string, dst *safepath.Dir, to string) error {
				install("/first.so\n")
				err := old(src, from, dst, to)
				if err == nil && second {
					install("/second.so\n")
				}
				return err
			}
			got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: []string{known}}, false)
			want := "/first.so\n"
			if second {
				want = "/second.so\n"
			}
			if got.Error == "" || len(got.Removed) > 0 || h.content(t) != want {
				t.Fatalf("result %+v, file %q", got, h.content(t))
			}
			if second {
				entries, err := os.ReadDir(filepath.Dir(h.file))
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					path := filepath.Join(filepath.Dir(h.file), e.Name())
					if data, err := os.ReadFile(path); err == nil && string(data) == "/first.so\n" && strings.Contains(got.Error, path) {
						return
					}
				}
				t.Error("no recovery path for displaced edit")
			}
		})
	}
}

// The kernel follows a link before "..", so an entry can spell the path of a
// packaged library and lead to another file.
func TestPreloadDotDotAfterALinkNamesTheRealFile(t *testing.T) {
	for _, packaged := range []bool{true, false} {
		h := newPreloadHost(t)
		for _, dir := range []string{"lib", "other/sub"} {
			if err := os.MkdirAll(filepath.Join(h.dir, dir), 0755); err != nil {
				t.Fatal(err)
			}
		}
		if packaged {
			h.owned = []string{h.library(t, "lib/z.so")}
		}
		h.library(t, "other/z.so")
		if err := os.Symlink(filepath.Join(h.dir, "other/sub"), filepath.Join(h.dir, "lib/link")); err != nil {
			t.Fatal(err)
		}
		entry := h.dir + "/lib/link/../z.so"
		lib, ok := inspectPreloadLibrary(entry)
		if want := []string{filepath.Join(h.dir, "other/z.so")}; !ok || !slices.Equal(lib.names, want) {
			t.Errorf("packaged=%v: names %q, want %q", packaged, lib.names, want)
		}
		putFile(t, h.file, entry+"\n")
		if got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false); len(got.Removed) != 1 {
			t.Errorf("packaged=%v: the entry stays: %+v", packaged, got)
		}
	}
}

// A relative symlink can have hard links in different directories. Its
// inode then says nothing about which directory supplies the target.
func TestPreloadDotDotDoesNotBorrowAHardLinksOwner(t *testing.T) {
	for _, info := range []platform.Info{almaHost, debianHost} {
		t.Run(string(info.OS), func(t *testing.T) {
			h := newPreloadHost(t)
			h.library(t, "lib/z.so.1")
			target := h.library(t, "other/z.so.1")
			if err := os.Mkdir(h.dir+"/other/sub", 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../other/sub", h.dir+"/lib/link"); err != nil {
				t.Fatal(err)
			}
			link := h.dir + "/other/z.so"
			if err := os.Symlink("z.so.1", link); err != nil {
				t.Fatal(err)
			}
			packaged := h.dir + "/lib/z.so"
			if err := os.Link(link, packaged); err != nil {
				t.Fatal(err)
			}
			h.owned = []string{packaged}
			entry := h.dir + "/lib/link/../z.so"
			lib, ok := inspectPreloadLibrary(entry)
			if want := []string{link, target}; !ok || !slices.Equal(lib.names, want) {
				t.Errorf("names %q, want %q", lib.names, want)
			}
			putFile(t, h.file, entry+"\n")
			got := RemoveNewPreloadEntries(t.Context(), info, PreloadRequest{}, false)
			if !slices.Equal(got.Removed, []string{entry}) || h.content(t) != "(no file)" {
				t.Errorf("result %+v, file %q", got, h.content(t))
			}
		})
	}
}

func TestPreloadDotDotShortenedPathIsNotADirectory(t *testing.T) {
	h := newPreloadHost(t)
	h.library(t, "lib/x")
	target := h.library(t, "other/x/sub/z.so")
	if err := os.Symlink("../other/x", h.dir+"/lib/link"); err != nil {
		t.Fatal(err)
	}
	lib, ok := inspectPreloadLibrary(h.dir + "/lib/link/../x/sub/z.so")
	if !ok || !slices.Equal(lib.names, []string{target}) {
		t.Errorf("names %q, want only %q", lib.names, target)
	}
}

func TestPreloadPackageListsVersionUnderLinkedDirectory(t *testing.T) {
	h := newPreloadHost(t)
	real := h.library(t, "versions/z.so.1")
	if err := os.Symlink("versions", h.dir+"/lib"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("z.so.1", h.dir+"/versions/z.so"); err != nil {
		t.Fatal(err)
	}
	entry := h.dir + "/lib/z.so"
	viaLink := h.dir + "/start.so"
	if err := os.Symlink(entry, viaLink); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{entry, entry + ".1", real} {
		h.owned = []string{owner}
		body := entry + "\n" + viaLink + "\n"
		putFile(t, h.file, body)
		got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
		if len(got.Removed) != 0 || h.content(t) != body || strings.Count(got.Error, "belongs to a package") != 2 {
			t.Errorf("owner %q: result %+v, file %q", owner, got, h.content(t))
		}
	}
}

func TestPreloadIntermediateDirectoryNames(t *testing.T) {
	h := newPreloadHost(t)
	target := h.library(t, "real/z.so.1")
	for from, to := range map[string]string{
		"alias": "lib", "lib": "real", "real/z.so": "z.so.1",
	} {
		if err := os.Symlink(to, h.dir+"/"+from); err != nil {
			t.Fatal(err)
		}
	}
	entry := h.dir + "/alias/z.so"
	lib, ok := inspectPreloadLibrary(entry)
	want := []string{entry, h.dir + "/lib/z.so", h.dir + "/real/z.so",
		entry + ".1", h.dir + "/lib/z.so.1", target}
	if !ok || !slices.Equal(lib.names, want) {
		t.Errorf("names %q, want %q", lib.names, want)
	}
	for _, info := range []platform.Info{almaHost, debianHost} {
		for _, owner := range []string{h.dir + "/lib/z.so", h.dir + "/lib/z.so.1"} {
			h.owned = []string{owner}
			putFile(t, h.file, entry+"\n")
			got := RemoveNewPreloadEntries(t.Context(), info, PreloadRequest{}, false)
			if len(got.Removed) != 0 || !strings.Contains(got.Error, "belongs to a package") || h.content(t) != entry+"\n" {
				t.Errorf("%s owner %q: result %+v, file %q", info.OS, owner, got, h.content(t))
			}
		}
	}
}

func TestPreloadIntermediateDirectoryWithLineBreak(t *testing.T) {
	h := newPreloadHost(t)
	h.library(t, "real/z.so")
	for from, to := range map[string]string{"alias": "lib\n", "lib\n": "real"} {
		if err := os.Symlink(to, h.dir+"/"+from); err != nil {
			t.Fatal(err)
		}
	}
	entry := h.dir + "/alias/z.so"
	putFile(t, h.file, entry+"\n")
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
	if h.queries != 0 || len(got.Removed) != 0 || h.content(t) != entry+"\n" {
		t.Errorf("%d queries, result %+v, file %q", h.queries, got, h.content(t))
	}
}

func TestPreloadLinkedDirectoryWithLineBreak(t *testing.T) {
	h := newPreloadHost(t)
	h.library(t, "lib/z.so")
	if err := os.Symlink("lib", h.dir+"/alias\r"); err != nil {
		t.Fatal(err)
	}
	entry := h.dir + "/alias\r/z.so"
	other := h.library(t, "other.so")
	putFile(t, h.file, entry+"\n"+other+"\n")
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
	if !slices.Equal(got.Removed, []string{other}) || h.content(t) != entry+"\n" {
		t.Errorf("result %+v, file %q", got, h.content(t))
	}
}

func TestPreloadPackageOwnsIntermediateLink(t *testing.T) {
	h := newPreloadHost(t)
	real := h.library(t, "real.so")
	middle := filepath.Join(h.dir, "middle.so")
	link := filepath.Join(h.dir, "link.so")
	for from, to := range map[string]string{link: middle, middle: real} {
		if err := os.Symlink(to, from); err != nil {
			t.Fatal(err)
		}
	}
	h.owned = []string{middle}
	putFile(t, h.file, link+"\n")
	if got := RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{}, false); len(got.Removed) != 0 || h.content(t) != link+"\n" {
		t.Errorf("removed packaged link: %+v", got)
	}
}

func TestPreloadByteNamesSurviveBaseline(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	path := h.library(t, "agent-\xff.so")
	putFile(t, h.file, path+"\n")
	RecordPreloadEntries(st)
	known, _, fresh := unknownPreloadEntries(st)
	if len(known) != 1 || known[0] != path || len(fresh) != 0 {
		t.Errorf("known %q, fresh %q", known, fresh)
	}
}

func TestPreloadRequestNeedsRecordedSet(t *testing.T) {
	for _, body := range []string{"null", "{}", `{"known":null}`} {
		err := HandlePreload(strings.NewReader(body), &strings.Builder{}, func(PreloadRequest) (PreloadResult, error) {
			t.Errorf("ran for %s", body)
			return PreloadResult{}, nil
		})
		if err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestPreloadUnconfirmedWriteIsReported(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	known := h.library(t, "agent.so") + "\n"
	putFile(t, h.file, known)
	RecordPreloadEntries(st)
	putFile(t, h.file, known+h.library(t, "new.so")+"\n")
	old := runPreloadWorker
	t.Cleanup(func() { runPreloadWorker = old })
	runPreloadWorker = func(context.Context, *config.Config, PreloadRequest) (PreloadResult, error) {
		putFile(t, h.file, known)
		if _, report := EvaluateSensitiveFileAppearance(h.file); !report {
			t.Error("a foreign edit matched a predicted write")
		}
		return PreloadResult{Status: string(actionlog.Refused)}, nil
	}
	if got := RespondToPreload(t.Context(), preloadCfg(), st, preloadFinding(h.file)); len(got) != 0 {
		t.Errorf("actions %+v", got)
	}
}

func TestPreloadLoaderDiagnosticDoesNotMaskOwnership(t *testing.T) {
	for _, info := range []platform.Info{almaHost, debianHost} {
		h := newPreloadHost(t)
		path := h.library(t, "new.so")
		putFile(t, h.file, path+"\n")
		withMockCmd(t, &mockCmd{runContextStdout: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			out, err := h.query(ctx, name, args...)
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				exit.Stderr = append([]byte("ERROR: ld.so: object '/missing' from /etc/ld.so.preload cannot be preloaded (cannot open shared object file): ignored.\n"), exit.Stderr...)
			}
			return out, err
		}})
		if got := RemoveNewPreloadEntries(t.Context(), info, PreloadRequest{}, false); len(got.Removed) != 1 || got.Removed[0] != path {
			t.Errorf("%s: %+v", info.OS, got)
		}
	}
}

func TestPreloadRefusesKernelFiles(t *testing.T) {
	h := newPreloadHost(t)
	if err := os.Symlink("/proc/version", h.file); err != nil {
		t.Fatal(err)
	}
	if f, _, err := openPreload(); err == nil {
		f.Close()
		t.Fatal("opened a kernel interface as a preload list")
	}
}

func TestPreloadRecheckAcceptsSuppressedMissingEntry(t *testing.T) {
	h, st := newPreloadHost(t), newTestStore(t)
	RecordPreloadEntries(st)
	path := filepath.Join(h.dir, "later.so")
	putFile(t, h.file, path+"\n")
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: "sensitive_file_modified", PathPattern: h.file}}); err != nil {
		t.Fatal(err)
	}
	if due, paused := PreloadRemovalDue(t.Context(), preloadCfg(), st); due || paused != nil {
		t.Fatal("due with suppression")
	}
	if err := st.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	h.library(t, "later.so")
	if due, paused := PreloadRemovalDue(t.Context(), preloadCfg(), st); due || paused != nil {
		t.Error("did not accept the suppressed entry")
	}
}

func TestPreloadRecheckAfterBackup(t *testing.T) {
	h := newPreloadHost(t)
	path := h.library(t, "agent.so")
	body := path + "\n"
	putFile(t, h.file, body)
	old := hardeningUndoSync
	t.Cleanup(func() { hardeningUndoSync = old })
	hardeningUndoSync = func(f *os.File) error {
		hardeningUndoSync = old
		if err := os.Rename(path, path+".moved"); err != nil {
			t.Fatal(err)
		}
		return old(f)
	}
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
	if got.Error == "" || len(got.Removed) != 0 || h.content(t) != body {
		t.Errorf("result %+v, file %q", got, h.content(t))
	}
}

func TestPreloadRPMStatusMatchesMissingFiles(t *testing.T) {
	h := newPreloadHost(t)
	path := h.library(t, "agent.so")
	body := path + "\n"
	putFile(t, h.file, body)
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("pkg\nfile " + path + " is not owned by any package\n"), exitStatus(2)
	}})
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
	if got.Status != string(actionlog.Refused) || h.content(t) != body {
		t.Errorf("inconsistent status led to %+v, file %q", got, h.content(t))
	}
}

func (h *preloadHost) mergeUsr(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		h.library(t, "usr/"+path)
	}
	for _, dir := range []string{"bin", "sbin", "lib"} {
		if err := os.Symlink("usr/"+dir, h.dir+"/"+dir); err != nil {
			t.Fatal(err)
		}
	}
	withMockOS(t, &mockOS{stat: func(path string) (os.FileInfo, error) {
		return os.Stat(h.dir + path)
	}})
}

func TestPreloadMergedUsrNames(t *testing.T) {
	h := newPreloadHost(t)
	h.mergeUsr(t, "bin/sh", "sbin/tool")
	h.owned = []string{"/bin/sh", "/usr/sbin/tool", "/usr/library/local.so"}
	got, err := new(preloadPlan).unpackagedFiles(t.Context(), debianHost, []string{"/usr/bin/sh", "/sbin/tool", "/library/local.so"})
	if err != nil || len(got) != 1 || got[0] != "/library/local.so" {
		t.Errorf("unowned = %q, err = %v", got, err)
	}
}

func TestPreloadSeparateUsrNames(t *testing.T) {
	h := newPreloadHost(t)
	h.owned = []string{"/lib/a.so", "/usr/lib/b.so"}
	h.library(t, "lib/a.so")
	h.library(t, "lib/b.so")
	h.library(t, "usr/lib/a.so")
	h.library(t, "usr/lib/b.so")
	withMockOS(t, &mockOS{stat: func(path string) (os.FileInfo, error) {
		return os.Stat(h.dir + path)
	}})
	paths := []string{"/lib/b.so", "/usr/lib/a.so"}
	got, err := new(preloadPlan).unpackagedFiles(t.Context(), debianHost, slices.Clone(paths))
	if err != nil || !slices.Equal(got, paths) {
		t.Errorf("unowned = %q, err = %v, want %q", got, err, paths)
	}
}

func TestPreloadPartlyMergedUsr(t *testing.T) {
	h := newPreloadHost(t)
	h.mergeUsr(t, "lib/a.so", "lib64/b.so", "lib64/arch/c.so")
	h.library(t, "lib64/b.so")
	if err := os.Symlink("../usr/lib64/arch", h.dir+"/lib64/arch"); err != nil {
		t.Fatal(err)
	}
	h.owned = []string{"/lib/a.so", "/lib64/b.so", "/lib64/arch/c.so"}
	paths := []string{"/usr/lib/a.so", "/usr/lib64/b.so", "/usr/lib64/arch/c.so"}
	got, err := new(preloadPlan).unpackagedFiles(t.Context(), debianHost, paths)
	if err != nil || !slices.Equal(got, []string{"/usr/lib64/b.so"}) {
		t.Errorf("unowned = %q, err = %v", got, err)
	}
}

func TestPreloadUsrDifferentFilesInSameDirectory(t *testing.T) {
	h := newPreloadHost(t)
	h.library(t, "usr/lib/z.so")
	other := h.library(t, "other.so")
	// A file mount can cover one name in two mounts of the same directory.
	withMockOS(t, &mockOS{stat: func(path string) (os.FileInfo, error) {
		if path == "/lib/z.so" {
			return os.Stat(other)
		}
		return os.Stat(h.dir + "/usr/" + strings.TrimPrefix(path, "/usr/"))
	}})
	if got := mergedUsrSpellings("/usr/lib/z.so"); !slices.Equal(got, []string{"/usr/lib/z.so"}) {
		t.Errorf("queried another file: %q", got)
	}
}

func TestPreloadUsrLayoutChangesDuringQuery(t *testing.T) {
	h := newPreloadHost(t)
	h.mergeUsr(t, "lib/z.so")
	h.owned = []string{"/lib/z.so"}
	h.onQuery = func() {
		if err := os.Rename(h.dir+"/lib", h.dir+"/old"); err != nil {
			t.Fatal(err)
		}
		h.library(t, "lib/z.so")
	}
	got, err := new(preloadPlan).unpackagedFiles(t.Context(), debianHost, []string{"/usr/lib/z.so"})
	if h.queries != 1 || len(got) != 0 || err == nil {
		t.Errorf("layout changed during query: %d queries, unowned = %q, err = %v", h.queries, got, err)
	}
}

func TestPreloadUsrLayoutChangesDuringBackup(t *testing.T) {
	h := newPreloadHost(t)
	h.library(t, "usr/lib/z.so")
	h.owned = []string{"/lib/z.so"}
	withMockOS(t, &mockOS{
		stat:  func(path string) (os.FileInfo, error) { return os.Stat(h.dir + path) },
		lstat: func(path string) (os.FileInfo, error) { return os.Lstat(h.dir + path) },
	})
	body := "/usr/lib/z.so\n"
	putFile(t, h.file, body)
	old := hardeningUndoSync
	t.Cleanup(func() { hardeningUndoSync = old })
	hardeningUndoSync = func(f *os.File) error {
		hardeningUndoSync = old
		if err := os.Symlink("usr/lib", h.dir+"/lib"); err != nil {
			t.Fatal(err)
		}
		return old(f)
	}
	got := RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{}, false)
	if !strings.Contains(got.Error, "library changed") || len(got.Removed) != 0 || h.content(t) != body {
		t.Errorf("result %+v, file %q", got, h.content(t))
	}
}

func TestPreloadUsrLookupFailure(t *testing.T) {
	h := newPreloadHost(t)
	h.library(t, "usr/lib/z.so")
	withMockOS(t, &mockOS{stat: func(path string) (os.FileInfo, error) {
		if strings.HasPrefix(path, "/lib") {
			return nil, os.ErrPermission
		}
		return os.Stat(h.dir + path)
	}})
	got, err := new(preloadPlan).unpackagedFiles(t.Context(), debianHost, []string{"/usr/lib/z.so"})
	if len(got) != 0 || err == nil {
		t.Errorf("unowned = %q, err = %v", got, err)
	}
}

// A name that cannot be resolved is not a name of the library. Otherwise a
// link to itself beside the entry is enough to keep the entry.
func TestPreloadUnresolvableNameIsNotTheLibrary(t *testing.T) {
	for name, target := range map[string]string{"loop": "x", "too long": strings.Repeat("d", 300)} {
		t.Run(name, func(t *testing.T) {
			h := newPreloadHost(t)
			h.library(t, "lib/other.so")
			h.library(t, "real/x/z.so")
			if err := os.Mkdir(h.dir+"/real/sub", 0755); err != nil {
				t.Fatal(err)
			}
			for link, to := range map[string]string{"/lib/link": "../real/sub", "/lib/x": target} {
				if err := os.Symlink(to, h.dir+link); err != nil {
					t.Fatal(err)
				}
			}
			entry := h.dir + "/lib/link/../x/z.so"
			putFile(t, h.file, entry+"\n")
			got := RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{}, false)
			if !slices.Equal(got.Removed, []string{entry}) {
				t.Errorf("the entry stays: %+v", got)
			}
		})
	}
}

// One entry that cannot be judged must not protect the others.
func TestPreloadLookupFailureKeepsOnlyItsEntry(t *testing.T) {
	h := newPreloadHost(t)
	h.library(t, "usr/lib/bad/z.so")
	h.library(t, "opt/new.so")
	withMockOS(t, &mockOS{
		stat: func(path string) (os.FileInfo, error) {
			if strings.HasPrefix(path, "/lib/bad") {
				return nil, syscall.EIO
			}
			return os.Stat(h.dir + path)
		},
		lstat: func(path string) (os.FileInfo, error) { return os.Lstat(h.dir + path) },
	})
	putFile(t, h.file, "/usr/lib/bad/z.so\n/opt/new.so\n")
	sink := captureActions(t)
	got := RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{}, false)
	if !slices.Equal(got.Removed, []string{"/opt/new.so"}) || h.content(t) != "/usr/lib/bad/z.so\n" {
		t.Errorf("result %+v, file %q", got, h.content(t))
	}
	if len(sink.records) != 1 || !strings.Contains(sink.records[0].Reason, "/usr/lib/bad/z.so cannot be checked") {
		t.Errorf("the action log does not say why the entry stays: %+v", sink.records)
	}
}

// The query runs in batches, and one entry can fill the list with others.
func TestPreloadLookupFailureInALongList(t *testing.T) {
	h := newPreloadHost(t)
	h.library(t, "usr/lib/bad/z.so")
	withMockOS(t, &mockOS{
		stat: func(path string) (os.FileInfo, error) {
			if strings.HasPrefix(path, "/lib/bad") {
				return nil, syscall.EIO
			}
			return os.Stat(h.dir + path)
		},
		lstat: func(path string) (os.FileInfo, error) { return os.Lstat(h.dir + path) },
	})
	// Sorted, the entry that fails is in the first batch, and the last batch
	// holds one path.
	want := []string{"/usr/zz/last.so"}
	for i := range 63 {
		want = append(want, fmt.Sprintf("/opt/%02d.so", i))
	}
	for _, name := range want {
		h.library(t, name)
	}
	slices.Sort(want)
	putFile(t, h.file, "/usr/lib/bad/z.so\n"+strings.Join(want, "\n")+"\n")
	got := RemoveNewPreloadEntries(t.Context(), debianHost, PreloadRequest{}, false)
	slices.Sort(got.Removed)
	if h.queries != 2 || !slices.Equal(got.Removed, want) || h.content(t) != "/usr/lib/bad/z.so\n" {
		t.Errorf("%d queries, %d removed, error %q, file %q", h.queries, len(got.Removed), got.Error, h.content(t))
	}
}
