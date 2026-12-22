package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/platform"
)

// plainHostSites serves srv/a and srv/b below the returned directory from
// Nginx, on a host without a panel.
func plainHostSites(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"srv/a", "srv/b"} {
		if err := os.MkdirAll(filepath.Join(root, site), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	conf := "http {\n server {\n  root " + root + "/srv/a;\n }\n server {\n  root " + root + "/srv/b;\n }\n}\n"
	if err := os.WriteFile(filepath.Join(root, "nginx.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	panel := platform.PanelNone
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	if !platform.SetOverrides(platform.Overrides{Panel: &panel}) {
		t.Fatal("panel fixture refused")
	}
	t.Cleanup(checks.FakeSiteHostForTest(platform.Info{OS: platform.OSDebian, WebServer: platform.WSNginx, NginxConfigDir: root,
		ApacheState: platform.ServiceInactive, NginxState: platform.ServiceActive}, root))
	return root
}

func writableFinding(t *testing.T, dir string) alert.Finding {
	t.Helper()
	path := filepath.Join(dir, "x.php")
	if err := os.WriteFile(path, []byte("<?php\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return alert.Finding{Check: "world_writable_php", Severity: alert.High, Message: "World-writable PHP file: " + path, FilePath: path,
		Site: &alert.SiteBinding{Root: dir, Dev: uint64(st.Dev), Ino: st.Ino, UID: st.Uid}}
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

// A click fixes a file in a site only the web server names, unless the site
// changed hands since the finding was stored.
func TestFixReachesFilesInFoundSites(t *testing.T) {
	root := plainHostSites(t)
	good, stale := writableFinding(t, filepath.Join(root, "srv/a")), writableFinding(t, filepath.Join(root, "srv/b"))
	stale.Site.UID++
	body := func(f alert.Finding) string {
		data, err := json.Marshal(map[string]string{"check": f.Check, "message": f.Message, "file_path": f.FilePath, "key": f.Key()})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, bulk := range []bool{false, true} {
		s := newTestServer(t, "tok")
		s.store.SetLatestFindings([]alert.Finding{good, stale})
		for _, f := range []alert.Finding{good, stale} {
			if err := os.Chmod(f.FilePath, 0o666); err != nil {
				t.Fatal(err)
			}
		}
		if bulk {
			w := httptest.NewRecorder()
			s.apiBulkFix(w, jsonPost("/api/v1/fix-bulk", "["+body(good)+","+body(stale)+"]"))
			if w.Code != http.StatusOK {
				t.Fatalf("bulk fix = %d %s", w.Code, w.Body)
			}
		} else {
			w := httptest.NewRecorder()
			s.apiFix(w, jsonPost("/api/v1/fix", body(good)))
			if w.Code != http.StatusOK {
				t.Fatalf("fix = %d %s", w.Code, w.Body)
			}
			w = httptest.NewRecorder()
			s.apiFix(w, jsonPost("/api/v1/fix", body(stale)))
			if w.Code == http.StatusOK {
				t.Fatalf("fix in a changed site = %d %s", w.Code, w.Body)
			}
		}
		if mode := fileMode(t, good.FilePath); mode != 0o644 {
			t.Errorf("bulk=%t: fixed file has mode %o", bulk, mode)
		}
		if mode := fileMode(t, stale.FilePath); mode != 0o666 {
			t.Errorf("bulk=%t: refused file has mode %o", bulk, mode)
		}
		if left := s.store.LatestFindings(); len(left) != 1 || left[0].Key() != stale.Key() {
			t.Errorf("bulk=%t: findings left %+v", bulk, left)
		}
	}
}

func TestBulkFixSharesOneSiteDiscovery(t *testing.T) {
	s := newTestServer(t, "tok")
	seen := map[*checks.SiteActions]int{}
	s.applyFix = func(site checks.SiteTarget, _ context.Context, _, _, _ string, _ ...string) checks.RemediationResult {
		seen[site.Actions]++
		return checks.RemediationResult{Success: true}
	}
	const item = `{"check":"world_writable_php","message":"World-writable PHP file: /srv/a/x.php"}`
	for range 2 {
		w := httptest.NewRecorder()
		s.apiBulkFix(w, jsonPost("/api/v1/fix-bulk", "["+item+","+item+"]"))
		if w.Code != http.StatusOK {
			t.Fatalf("bulk fix = %d %s", w.Code, w.Body)
		}
	}
	if len(seen) != 2 || seen[nil] != 0 {
		t.Fatalf("%d site selections for 2 requests: %v", len(seen), seen)
	}
}
