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
	if PreloadRemovalDue(t.Context(), preloadCfg(), st) {
		t.Fatal("due with suppression")
	}
	if err := st.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	h.library(t, "later.so")
	if PreloadRemovalDue(t.Context(), preloadCfg(), st) {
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

func TestPreloadMergedUsrNames(t *testing.T) {
	h := newPreloadHost(t)
	h.owned = []string{"/bin/sh", "/usr/sbin/tool", "/usr/library/local.so"}
	got, err := unpackagedFiles(t.Context(), debianHost, []string{"/usr/bin/sh", "/sbin/tool", "/library/local.so"})
	if err != nil || len(got) != 1 || got[0] != "/library/local.so" {
		t.Errorf("unowned = %q, err = %v", got, err)
	}
}
