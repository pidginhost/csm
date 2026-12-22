package webui

import (
	"context"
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
		// Leave the finding stored for the second item.
		return checks.RemediationResult{Error: "not applied"}
	}
	const item = `{"check":"world_writable_php","message":"World-writable PHP file: /srv/a/x.php"}`
	for range 2 {
		s.store.SetLatestFindings([]alert.Finding{{Check: "world_writable_php", Message: "World-writable PHP file: /srv/a/x.php", FilePath: "/srv/a/x.php"}})
		s.apiBulkFix(httptest.NewRecorder(), jsonPost("/api/v1/fix-bulk", "["+item+","+item+"]"))
	}
	if len(seen) != 2 || seen[nil] != 0 {
		t.Fatalf("%d site selections for 2 requests: %v", len(seen), seen)
	}
	for _, items := range seen {
		if items != 2 {
			t.Fatalf("a request shared its selection between %d of 2 items", items)
		}
	}
}

// Site authority comes with a stored finding. A request that matches none
// names its own file, which only the account and temp roots may bound.
func TestFixGivesSiteAuthorityOnlyToStoredFindings(t *testing.T) {
	for _, tc := range []struct {
		name string
		// home puts the file below an account root instead of a site.
		home bool
		// arrange returns the stored finding and the request for file f.
		arrange     func(f alert.Finding) (stored alert.Finding, request map[string]string)
		fixed       bool
		discoveries int
	}{
		{name: "unknown key", arrange: func(f alert.Finding) (alert.Finding, map[string]string) {
			return alert.Finding{}, map[string]string{"message": f.Message, "file_path": f.FilePath, "key": "world_writable_php:unknown"}
		}},
		{name: "no key and unmatched message", arrange: func(f alert.Finding) (alert.Finding, map[string]string) {
			other := f
			other.Message = "World-writable PHP file"
			return other, map[string]string{"message": "another message", "file_path": f.FilePath}
		}},
		{name: "stored finding without a path", arrange: func(f alert.Finding) (alert.Finding, map[string]string) {
			f.Message, f.Site = "World-writable PHP file", nil
			path := f.FilePath
			f.FilePath = ""
			return f, map[string]string{"message": f.Message, "file_path": path, "key": f.Key()}
		}},
		{name: "stored finding for another path", arrange: func(f alert.Finding) (alert.Finding, map[string]string) {
			path := f.FilePath
			f.FilePath, f.Site = filepath.Join(filepath.Dir(path), "other.php"), nil
			return f, map[string]string{"message": f.Message, "file_path": path, "key": f.Key()}
		}},
		{name: "unmatched below an account root", home: true, fixed: true, arrange: func(f alert.Finding) (alert.Finding, map[string]string) {
			return alert.Finding{}, map[string]string{"message": f.Message, "file_path": f.FilePath}
		}},
		{name: "stored finding", fixed: true, discoveries: 1, arrange: func(f alert.Finding) (alert.Finding, map[string]string) {
			return f, map[string]string{"message": f.Message, "file_path": f.FilePath, "key": f.Key()}
		}},
		{name: "stored finding without a binding", fixed: true, discoveries: 1, arrange: func(f alert.Finding) (alert.Finding, map[string]string) {
			f.Site = nil
			return f, map[string]string{"message": f.Message}
		}},
	} {
		for _, bulk := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/fix", true: "/bulk"}[bulk], func(t *testing.T) {
				root := plainHostSites(t)
				homes := filepath.Join(root, "homes")
				t.Cleanup(checks.SetAccountHomeRootsForTest([]string{homes}))
				discoveries := 0
				t.Cleanup(checks.StubSiteDiscoveryForTest(func() checks.SiteRoots {
					discoveries++
					return checks.ResolveSiteRoots(context.Background(), nil)
				}))
				dir := filepath.Join(root, "srv/a")
				if tc.home {
					dir = filepath.Join(homes, "alice/public_html")
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				file := writableFinding(t, dir)
				stored, request := tc.arrange(file)
				request["check"] = file.Check
				body, err := json.Marshal(request)
				if err != nil {
					t.Fatal(err)
				}
				s := newTestServer(t, "tok")
				if stored.Check != "" {
					s.store.SetLatestFindings([]alert.Finding{stored})
				}
				w := httptest.NewRecorder()
				if bulk {
					s.apiBulkFix(w, jsonPost("/api/v1/fix-bulk", "["+string(body)+"]"))
				} else {
					s.apiFix(w, jsonPost("/api/v1/fix", string(body)))
				}
				want := os.FileMode(0o666)
				if tc.fixed {
					want = 0o644
				}
				if mode := fileMode(t, file.FilePath); mode != want || (w.Code == http.StatusOK) != tc.fixed {
					t.Errorf("mode %o, want %o; response %d %s", mode, want, w.Code, w.Body)
				}
				if discoveries != tc.discoveries {
					t.Errorf("%d discoveries, want %d", discoveries, tc.discoveries)
				}
			})
		}
	}
}

// A re-check clears a stored finding once its file in a found site is right.
// A site that is gone proves nothing, and neither does a request that matches
// no stored finding.
func TestRecheckReachesFilesInFoundSites(t *testing.T) {
	root := plainHostSites(t)
	good, gone := writableFinding(t, filepath.Join(root, "srv/a")), writableFinding(t, filepath.Join(root, "srv/b"))
	s := newTestServer(t, "tok")
	s.store.SetLatestFindings([]alert.Finding{good, gone})
	recheck := func(f alert.Finding, message string) checks.VerifyResult {
		t.Helper()
		body, err := json.Marshal(map[string]string{"check": f.Check, "message": message, "file_path": f.FilePath})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.apiVerifyFinding(w, jsonPost("/api/v1/verify-finding", string(body)))
		var res checks.VerifyResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != http.StatusOK {
			t.Fatalf("%d %s: %v", w.Code, w.Body, err)
		}
		return res
	}
	if res := recheck(good, good.Message); !res.Checked || res.Resolved {
		t.Errorf("writable file: %+v", res)
	}
	if err := os.Chmod(good.FilePath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Dir(gone.FilePath), filepath.Join(root, "srv/old")); err != nil {
		t.Fatal(err)
	}
	if res := recheck(good, "another message"); res.Checked {
		t.Errorf("unmatched request: %+v", res)
	}
	if res := recheck(gone, gone.Message); res.Checked {
		t.Errorf("vanished site: %+v", res)
	}
	if res := recheck(good, good.Message); !res.Resolved {
		t.Errorf("repaired file: %+v", res)
	}
	if left := s.store.LatestFindings(); len(left) != 1 || left[0].Key() != gone.Key() {
		t.Errorf("findings left %+v", left)
	}
}

// A performance fix reaches a file in a found site through its stored finding
// only: the path in the request is the client's own choice.
func TestPerformanceFixesReachFoundSites(t *testing.T) {
	for _, tc := range []struct {
		name, file, body string
		finding          func(path string) alert.Finding
		call             func(*Server, http.ResponseWriter, *http.Request)
		// refused is why the fix stops even with a stored finding.
		refused string
	}{
		{name: "error log", file: "error_log", body: "PHP Warning: noise\n", call: (*Server).apiPerfFixErrorLog, finding: func(p string) alert.Finding {
			return alert.Finding{Check: "perf_error_logs", Message: "Bloated error_log: " + p}
		}},
		{name: "display errors", file: ".user.ini", body: "display_errors = On\n", call: (*Server).apiPerfFixDisplayErrors, finding: func(p string) alert.Finding {
			return alert.Finding{Check: "perf_wp_config", Message: "display_errors enabled in production for a", Details: "File: " + p + ", Value: On"}
		}},
		{name: "wp-cron", file: "wp-config.php", body: "<?php\nrequire 'wp-settings.php';\n", call: (*Server).apiPerfFixWPCron, refused: "cannot verify all the code", finding: func(p string) alert.Finding {
			return alert.Finding{Check: "perf_wp_cron", Message: "WP-Cron not disabled for a", Details: "File: " + p + " - add define('DISABLE_WP_CRON', true); and use a real cron job instead"}
		}},
	} {
		for _, stored := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: " unmatched", true: " stored"}[stored], func(t *testing.T) {
				path := filepath.Join(plainHostSites(t), "srv/a", tc.file)
				if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
					t.Fatal(err)
				}
				s := newTestServer(t, "tok")
				f := tc.finding(path)
				f.Severity = alert.Warning
				if stored {
					s.store.SetLatestFindings([]alert.Finding{f})
				}
				body, err := json.Marshal(map[string]string{"path": path, "key": f.Key()})
				if err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				tc.call(s, w, jsonPost("/", string(body)))
				after, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				fixed := stored && tc.refused == ""
				if (w.Code == http.StatusOK) != fixed || (string(after) != tc.body) != fixed {
					t.Errorf("%d %s, file %q", w.Code, w.Body, after)
				}
				want := "outside the allowed remediation roots"
				if stored {
					want = tc.refused
				}
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("answer %s, want %q", w.Body, want)
				}
				if left := len(s.store.LatestFindings()); left != 0 && fixed {
					t.Errorf("%d findings left", left)
				}
			})
		}
	}
}

// The page offers no button that can only be refused. The finding stays.
func TestWPCronFixIsNotOfferedInFoundSites(t *testing.T) {
	root := plainHostSites(t)
	covered := filepath.Join(root, "covered")
	if err := os.MkdirAll(covered, 0o755); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, "tok")
	s.cfg.AccountRoots = []string{covered}
	details := func(path string) string {
		return "File: " + path + " - add define('DISABLE_WP_CRON', true); and use a real cron job instead"
	}
	found, inRoot := filepath.Join(root, "srv/a/wp-config.php"), filepath.Join(covered, "wp-config.php")
	s.store.SetLatestFindings([]alert.Finding{
		{Check: "perf_wp_cron", Message: "found", Details: details(found)},
		{Check: "perf_wp_cron", Message: "in root", Details: details(inRoot)},
		{Check: "perf_error_logs", Message: "Bloated error_log: " + filepath.Join(root, "srv/a/error_log")},
	})
	s.samplePerf = func() *perfMetrics { return &perfMetrics{} }
	w := httptest.NewRecorder()
	s.apiPerformance(w, httptest.NewRequest(http.MethodGet, "/api/v1/performance", nil))
	var resp struct {
		Findings []struct {
			Message   string `json:"message"`
			ManualFix bool   `json:"manual_fix"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Findings) != 3 {
		t.Fatalf("answer %s, %v; want three findings", w.Body, err)
	}
	for _, f := range resp.Findings {
		if want := f.Message == "found"; f.ManualFix != want {
			t.Errorf("%q: manual_fix %v, want %v", f.Message, f.ManualFix, want)
		}
	}
}
