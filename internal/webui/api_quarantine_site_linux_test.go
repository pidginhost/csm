//go:build linux

package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/safepath"
)

func siteBindingOf(t *testing.T, dir string) *alert.SiteBinding {
	t.Helper()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return &alert.SiteBinding{Root: dir, Dev: uint64(st.Dev), Ino: st.Ino, UID: st.Uid}
}

// siteQuarantine is a quarantine holding one item of a found site.
type siteQuarantine struct {
	root, site, dir string
	isDir           bool
}

func newSiteQuarantine(t *testing.T, isDir bool) *siteQuarantine {
	t.Helper()
	q := &siteQuarantine{root: plainHostSites(t), dir: t.TempDir(), isDir: isDir}
	q.site = filepath.Join(q.root, "srv/a")
	withQuarantineRestoreRoots(t, filepath.Join(q.root, "legacy"))
	withQuarantineDir(t, q.dir)
	return q
}

func (q *siteQuarantine) store(t *testing.T, meta checks.QuarantineMeta) {
	t.Helper()
	meta.Owner, meta.Group, meta.Mode = os.Getuid(), os.Getgid(), "-rw-r-----"
	content := filepath.Join(q.dir, "item")
	if q.isDir {
		meta.Mode = "drwxr-x---"
		if err := os.Mkdir(content, 0o700); err != nil {
			t.Fatal(err)
		}
		content = filepath.Join(content, "file")
	}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string][]byte{content: []byte("original bytes"), filepath.Join(q.dir, "item.meta"): data} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func (q *siteQuarantine) restore(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	newRestoreServer(t).apiQuarantineRestore(w, newRestoreRequest(t, map[string]string{"id": "item"}))
	return w
}

// assertKept checks that a refusal left the item and its record alone.
func (q *siteQuarantine) assertKept(t *testing.T) {
	t.Helper()
	content := filepath.Join(q.dir, "item")
	if q.isDir {
		content = filepath.Join(content, "file")
	}
	if data, err := os.ReadFile(content); err != nil || string(data) != "original bytes" {
		t.Errorf("quarantined item: %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(q.dir, "item.meta")); err != nil {
		t.Errorf("quarantine record: %v", err)
	}
}

func entriesBelow(t *testing.T, dir string) []string {
	t.Helper()
	var got []string
	err := filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err == nil && path != dir {
			got = append(got, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRestoreIntoFoundSite(t *testing.T) {
	for _, isDir := range []bool{false, true} {
		t.Run(map[bool]string{false: "file", true: "directory"}[isDir], func(t *testing.T) {
			q := newSiteQuarantine(t, isDir)
			// Both parents are gone with the quarantined file.
			path := filepath.Join(q.site, "wp-content/uploads/item")
			q.store(t, checks.QuarantineMeta{OriginalPath: path, Site: siteBindingOf(t, q.site)})
			if w := q.restore(t); w.Code != http.StatusOK {
				t.Fatalf("restore = %d %s", w.Code, w.Body)
			}
			content := path
			if isDir {
				content = filepath.Join(path, "file")
			}
			if data, err := os.ReadFile(content); err != nil || string(data) != "original bytes" {
				t.Errorf("restored %q, %v", data, err)
			}
			for _, parent := range []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path))} {
				if mode := fileMode(t, parent); mode != 0o755 {
					t.Errorf("%s has mode %o", parent, mode)
				}
			}
			if left := entriesBelow(t, q.dir); len(left) != 0 {
				t.Errorf("quarantine still holds %v", left)
			}
		})
	}
}

func TestRestoreIntoFoundSiteRefusals(t *testing.T) {
	const advice = "only if root alone controls a dedicated directory above it"
	for _, tc := range []struct {
		name string
		// arrange changes the record or the host before the restore.
		arrange func(t *testing.T, q *siteQuarantine, meta *checks.QuarantineMeta)
		want    string
	}{
		{"no binding", func(_ *testing.T, _ *siteQuarantine, m *checks.QuarantineMeta) { m.Site = nil }, advice},
		{"unclean recorded path", func(_ *testing.T, q *siteQuarantine, m *checks.QuarantineMeta) {
			m.OriginalPath = q.site + "/missing/../sub/item"
		}, "outside the allowed restore roots"},
		{"another owner", func(_ *testing.T, _ *siteQuarantine, m *checks.QuarantineMeta) { m.Site.UID++ }, advice},
		{"replaced site", func(t *testing.T, q *siteQuarantine, _ *checks.QuarantineMeta) {
			if err := os.Rename(q.site, q.site+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(q.site, 0o755); err != nil {
				t.Fatal(err)
			}
		}, advice},
		{"site no longer declared", func(t *testing.T, q *siteQuarantine, _ *checks.QuarantineMeta) {
			if err := os.WriteFile(filepath.Join(q.root, "nginx.conf"), []byte("http {\n server {\n  root "+q.root+"/srv/b;\n }\n}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, advice},
		{"the binding of another site", func(t *testing.T, q *siteQuarantine, m *checks.QuarantineMeta) {
			m.Site = siteBindingOf(t, filepath.Join(q.root, "srv/b"))
		}, advice},
		{"outside every site", func(_ *testing.T, q *siteQuarantine, m *checks.QuarantineMeta) {
			m.OriginalPath, m.Site = filepath.Join(q.root, "srv/other/item"), nil
		}, "outside the allowed restore roots"},
		{"parent is a link", func(t *testing.T, q *siteQuarantine, _ *checks.QuarantineMeta) {
			if err := os.Symlink(filepath.Join(q.root, "srv/b"), filepath.Join(q.site, "sub")); err != nil {
				t.Fatal(err)
			}
		}, "contains a link"},
		{"virtual patch record", func(_ *testing.T, _ *siteQuarantine, m *checks.QuarantineMeta) {
			m.RestoreAction = "virtual_patch"
		}, "outside the allowed restore roots"},
		{"file is back", func(t *testing.T, _ *siteQuarantine, m *checks.QuarantineMeta) {
			if err := os.MkdirAll(filepath.Dir(m.OriginalPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(m.OriginalPath, []byte("new"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "exists"},
	} {
		for _, isDir := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/file", true: "/directory"}[isDir], func(t *testing.T) {
				q := newSiteQuarantine(t, isDir)
				meta := checks.QuarantineMeta{OriginalPath: filepath.Join(q.site, "sub/item"), Site: siteBindingOf(t, q.site)}
				tc.arrange(t, q, &meta)
				q.store(t, meta)
				before := strings.Join(entriesBelow(t, filepath.Join(q.root, "srv")), "\n")
				w := q.restore(t)
				if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), tc.want) {
					t.Errorf("restore = %d %s, want a refusal with %q", w.Code, w.Body, tc.want)
				}
				q.assertKept(t)
				if after := strings.Join(entriesBelow(t, filepath.Join(q.root, "srv")), "\n"); after != before {
					t.Errorf("sites changed from\n%s\nto\n%s", before, after)
				}
			})
		}
	}
}

// The site directory moves away while the restore is under way. The file must
// not stay in the moved one, and the new one gets nothing.
func TestRestoreRefusesASiteMovedDuringIt(t *testing.T) {
	for _, phase := range []string{"file", "directory", "directory sync"} {
		t.Run(phase, func(t *testing.T) {
			q := newSiteQuarantine(t, phase != "file")
			q.store(t, checks.QuarantineMeta{OriginalPath: filepath.Join(q.site, "item"), Site: siteBindingOf(t, q.site)})
			swap := func() {
				if err := os.Rename(q.site, q.site+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(q.site, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { quarantineRestoreBeforeFinalizeForTest, quarantineRestoreAfterDirectoryMoveForTest = nil, nil })
			switch phase {
			case "directory sync":
				syncParent := syncQuarantineRestoredParent
				t.Cleanup(func() { syncQuarantineRestoredParent = syncParent })
				syncQuarantineRestoredParent = func(parent *safepath.Dir) error {
					swap()
					return syncParent(parent)
				}
			case "directory":
				quarantineRestoreAfterDirectoryMoveForTest = swap
			case "file":
				quarantineRestoreBeforeFinalizeForTest = func(string) { swap() }
			}
			if w := q.restore(t); w.Code != http.StatusConflict {
				t.Errorf("restore = %d %s", w.Code, w.Body)
			}
			q.assertKept(t)
			if left := append(entriesBelow(t, q.site), entriesBelow(t, q.site+".old")...); len(left) != 0 {
				t.Errorf("sites hold %v", left)
			}
		})
	}
}
