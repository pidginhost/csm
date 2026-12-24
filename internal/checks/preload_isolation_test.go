//go:build linux

package checks

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/platform"
)

func TestPreloadIsolateQueryFailure(t *testing.T) {
	for _, info := range []platform.Info{almaHost, debianHost} {
		for _, failure := range []string{"diagnostic", "disappeared", "incomplete", "fatal status"} {
			t.Run(string(info.OS)+"/"+failure, func(t *testing.T) {
				h, sink := newPreloadHost(t), captureActions(t)
				a, bad, owned, z := h.library(t, "a.so"), h.library(t, "bad.so"), h.library(t, "owned.so"), h.library(t, "z.so")
				h.owned = []string{owned}
				putFile(t, h.file, strings.Join([]string{a, bad, owned, z}, "\n")+"\n")
				withMockCmd(t, &mockCmd{runContextStdout: func(ctx context.Context, tool string, args ...string) ([]byte, error) {
					if !slices.Contains(args, bad) {
						return h.query(ctx, tool, args...)
					}
					if failure == "disappeared" {
						if err := os.Remove(bad); err != nil && !errors.Is(err, os.ErrNotExist) {
							t.Fatal(err)
						}
					}
					if failure != "diagnostic" {
						args = slices.DeleteFunc(slices.Clone(args), func(arg string) bool { return arg == bad })
					}
					out, err := h.query(ctx, tool, args...)
					if failure == "incomplete" {
						return out, err
					}
					var exit *exec.ExitError
					if failure == "fatal status" || !errors.As(err, &exit) {
						err = exitStatus(2)
						if !errors.As(err, &exit) {
							t.Fatal(err)
						}
					}
					exit.Stderr = append(exit.Stderr, []byte("unexpected diagnostic for "+bad+"\n")...)
					return out, err
				}})
				got := RemoveNewPreloadEntries(t.Context(), info, PreloadRequest{}, false)
				if !slices.Equal(got.Removed, []string{a, z}) || h.content(t) != bad+"\n"+owned+"\n" {
					t.Fatalf("result %+v, file %q", got, h.content(t))
				}
				if len(sink.records) != 1 || !strings.Contains(sink.records[0].Reason, bad+" cannot be checked") ||
					!strings.Contains(sink.records[0].Reason, owned+" belongs to a package") || strings.Contains(sink.records[0].Reason, "unexpected diagnostic") {
					t.Errorf("action log %+v", sink.records)
				}
			})
		}
	}
}

func TestPreloadIsolateChangeAfterBackup(t *testing.T) {
	for _, info := range []platform.Info{almaHost, debianHost} {
		t.Run(string(info.OS), func(t *testing.T) {
			h, sink := newPreloadHost(t), captureActions(t)
			changed, stable := h.library(t, "changed.so"), h.library(t, "stable.so")
			putFile(t, h.file, "# keep\n"+changed+"\n"+stable+"\n")
			old := hardeningUndoSync
			t.Cleanup(func() { hardeningUndoSync = old })
			hardeningUndoSync = func(f *os.File) error {
				hardeningUndoSync = old
				if err := os.Remove(changed); err != nil {
					t.Fatal(err)
				}
				return old(f)
			}
			got := RemoveNewPreloadEntries(t.Context(), info, PreloadRequest{}, false)
			if !slices.Equal(got.Removed, []string{stable}) || h.content(t) != "# keep\n"+changed+"\n" || got.Written == nil {
				t.Fatalf("result %+v, file %q", got, h.content(t))
			}
			files, err := os.ReadDir(filepath.Dir(h.file))
			if err != nil || len(files) != 1 || files[0].Name() != filepath.Base(h.file) {
				t.Errorf("staged files %v, error %v", files, err)
			}
			if len(sink.records) != 1 || sink.records[0].Result != actionlog.Applied ||
				!strings.Contains(sink.records[0].Reason, "no package owns "+stable+"; left in place: "+changed+" changed") {
				t.Errorf("action log %+v", sink.records)
			}
		})
	}
}

func TestPreloadMergedUsrOwnerOnBothFamilies(t *testing.T) {
	for _, info := range []platform.Info{almaHost, debianHost} {
		t.Run(string(info.OS), func(t *testing.T) {
			h := newPreloadHost(t)
			h.mergeUsr(t, "lib/owned.so", "lib/free.so")
			h.owned = []string{"/lib/owned.so"}
			paths := []string{"/usr/lib/owned.so", "/usr/lib/free.so"}
			got, err := new(preloadPlan).unpackagedFiles(t.Context(), info, paths)
			if err != nil || !slices.Equal(got, []string{"/usr/lib/free.so"}) {
				t.Errorf("unowned %q, err %v", got, err)
			}
		})
	}
}

func TestPreloadRPMRequiresConsistentAnswers(t *testing.T) {
	h := newPreloadHost(t)
	path := h.library(t, "packaged.so")
	putFile(t, h.file, path+"\n")
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("pkg\nfile " + path + " is not owned by any package\nowner\n"), exitStatus(1)
	}})
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
	if got.Status != string(actionlog.Refused) || h.content(t) != path+"\n" {
		t.Errorf("inconsistent records led to %+v, file %q", got, h.content(t))
	}
}

func TestPreloadRPMWithMultipleOwners(t *testing.T) {
	h := newPreloadHost(t)
	free, owned := h.library(t, "a.so"), h.library(t, "b.so")
	h.owned = []string{owned}
	putFile(t, h.file, free+"\n"+owned+"\n")
	withMockCmd(t, &mockCmd{runContextStdout: func(ctx context.Context, tool string, args ...string) ([]byte, error) {
		out, err := h.query(ctx, tool, args...)
		return []byte(strings.ReplaceAll(string(out), "pkg\n", "pkg\nother\n")), err
	}})
	got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{}, false)
	if !slices.Equal(got.Removed, []string{free}) || h.content(t) != owned+"\n" {
		t.Errorf("result %+v, file %q", got, h.content(t))
	}
}

func TestPreloadQueryCancellationStopsRetries(t *testing.T) {
	for _, info := range []platform.Info{almaHost, debianHost} {
		t.Run(string(info.OS), func(t *testing.T) {
			h := newPreloadHost(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h.onQuery, h.fails = cancel, true
			body := h.library(t, "a.so") + "\n" + h.library(t, "b.so") + "\n"
			putFile(t, h.file, body)
			got := RemoveNewPreloadEntries(ctx, info, PreloadRequest{}, false)
			if h.queries != 1 || got.Error != context.Canceled.Error() || h.content(t) != body {
				t.Errorf("%d queries, result %+v, file %q", h.queries, got, h.content(t))
			}
		})
	}
}

// A lookup error for one spelling leaves only its entry undecided. A
// spelling that the kernel cannot resolve cannot supply a package owner.
func TestPreloadAlternateNameErrors(t *testing.T) {
	for _, info := range []platform.Info{almaHost, debianHost} {
		t.Run(string(info.OS), func(t *testing.T) {
			h := newPreloadHost(t)
			h.mergeUsr(t, "lib/io.so", "lib/loop.so", "lib/long.so", "lib/missing.so", "lib/plain.so")
			failures := map[string]error{
				"/lib/io.so": syscall.EIO, "/lib/loop.so": syscall.ELOOP,
				"/lib/long.so": syscall.ENAMETOOLONG, "/lib/missing.so": syscall.ENOENT,
				"/lib/plain.so": syscall.ENOTDIR,
			}
			withMockOS(t, &mockOS{
				stat: func(path string) (os.FileInfo, error) {
					if err := failures[path]; err != nil {
						return nil, &os.PathError{Op: "stat", Path: path, Err: err}
					}
					return os.Stat(h.dir + path)
				},
				lstat: func(path string) (os.FileInfo, error) { return os.Lstat(h.dir + path) },
			})
			for path := range failures {
				h.owned = append(h.owned, path)
			}
			want := []string{"/usr/lib/loop.so", "/usr/lib/long.so", "/usr/lib/missing.so", "/usr/lib/plain.so"}
			putFile(t, h.file, "/usr/lib/io.so\n"+strings.Join(want, "\n")+"\n")
			got := RemoveNewPreloadEntries(t.Context(), info, PreloadRequest{}, false)
			if !slices.Equal(got.Removed, want) || h.content(t) != "/usr/lib/io.so\n" {
				t.Errorf("result %+v, file %q", got, h.content(t))
			}
		})
	}
}
