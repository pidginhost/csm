//go:build linux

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
	"github.com/pidginhost/csm/internal/state"
)

// ownedPlainHostSites is plainHostSites with both sites owned by alice, who
// has no home. No fix root covers them.
func ownedPlainHostSites(t *testing.T) string {
	t.Helper()
	root := plainHostSites(t)
	t.Cleanup(checks.SetSiteOwnerForTest(func(uint32) (string, bool, error) { return "alice", true, nil }))
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{filepath.Join(root, "homes")}))
	t.Cleanup(checks.SetQuarantineFixRootsForTest([]string{filepath.Join(root, "none")}))
	return root
}

// A file a full scan finds in a site is quarantined with that finding and
// comes back unchanged through the restore handler.
func TestFullScanOfFoundSiteQuarantineAndRestore(t *testing.T) {
	root := ownedPlainHostSites(t)
	qdir := t.TempDir()
	t.Cleanup(checks.SetQuarantineDirForTest(qdir))
	withQuarantineDir(t, qdir)
	withQuarantineRestoreRoots(t, filepath.Join(root, "legacy"))
	path := filepath.Join(root, "srv/a/shop/c99.php")
	const body = "<?php // test file\n"
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	server := newRestoreServer(t)

	findings := checks.RunAccountScanWithOptions(context.Background(), server.cfg, nil, "alice", checks.FullScanOptions(server.cfg, false))
	var found *alert.Finding
	for i := range findings {
		if findings[i].FilePath == path {
			found = &findings[i]
		}
	}
	if found == nil || found.TenantID != "alice" || found.Site == nil || *found.Site != *siteBindingOf(t, filepath.Join(root, "srv/a")) {
		t.Fatalf("findings %+v, want %s bound to its site", findings, path)
	}
	target := checks.SiteTarget{Actions: checks.NewSiteActions(context.Background(), server.cfg), Binding: found.Site}
	if res, eligible := target.QuarantineFindingFile(*found); !eligible || !res.Success {
		t.Fatalf("quarantine: %+v, %v", res, eligible)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("file is still there: %v", err)
	}

	listed := httptest.NewRecorder()
	server.apiQuarantine(listed, httptest.NewRequest(http.MethodGet, "/api/v1/quarantine", nil))
	var entries []struct {
		ID   string `json:"id"`
		Path string `json:"original_path"`
	}
	decodeItems(t, listed.Body.Bytes(), &entries)
	if len(entries) != 1 || entries[0].Path != path {
		t.Fatalf("quarantine lists %+v", entries)
	}
	restored := httptest.NewRecorder()
	server.apiQuarantineRestore(restored, newRestoreRequest(t, map[string]string{"id": entries[0].ID}))
	if restored.Code != http.StatusOK {
		t.Fatalf("restore = %d %s", restored.Code, restored.Body)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != body {
		t.Errorf("restored %q, %v", data, err)
	}
	if st := info.Sys().(*syscall.Stat_t); info.Mode() != 0o640 || int(st.Uid) != os.Getuid() || int(st.Gid) != os.Getgid() {
		t.Errorf("restored with mode %v, owner %d:%d", info.Mode(), st.Uid, st.Gid)
	}
}

type accountScanAnswer struct {
	Count   int
	Listed  *int
	SiteGap *string `json:"site_gap"`
}

func scanAlice(t *testing.T, s *Server) (accountScanAnswer, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.apiScanAccount(w, jsonPost("/api/v1/scan-account", `{"account":"alice"}`))
	var got accountScanAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
		t.Fatalf("scan = %d %s, %v", w.Code, w.Body, err)
	}
	return got, w.Body.String()
}

func TestScanAccountCountsFoundSites(t *testing.T) {
	root := ownedPlainHostSites(t)
	for _, site := range []string{"srv/a", "srv/b"} {
		if err := os.WriteFile(filepath.Join(root, site, "c99.php"), []byte("<?php\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := newTestServer(t, "tok")
	got, body := scanAlice(t, s)
	if got.Count != 2 || got.Listed == nil || *got.Listed != 0 || got.SiteGap != nil {
		t.Fatalf("scan = %s, want 2 findings, none listed, no gap", body)
	}

	// Only what the Findings page shows for this account counts as listed.
	findings := checks.RunAccountScan(s.liveCfg(), nil, "alice")
	if len(findings) != 2 {
		t.Fatalf("findings %+v", findings)
	}
	findings[1].TenantID = "bob"
	s.store.SetLatestFindings(findings)
	if got, body = scanAlice(t, s); got.Count != 2 || got.Listed == nil || *got.Listed != 1 {
		t.Errorf("scan = %s, want 1 of 2 findings listed", body)
	}
	if err := s.store.SaveSuppressions([]state.SuppressionRule{{ID: "1", Check: findings[0].Check}}); err != nil {
		t.Fatal(err)
	}
	if got, body = scanAlice(t, s); got.Count != 2 || got.Listed == nil || *got.Listed != 0 {
		t.Errorf("scan = %s, want no suppressed finding listed", body)
	}
}

// The row about unresolved sites is no finding of the account.
func TestScanAccountReportsSiteGapApart(t *testing.T) {
	root := ownedPlainHostSites(t)
	conf := "http {\n server {\n  root " + root + "/srv/a;\n }\n server {\n  root " + root + "/srv/$host;\n }\n}\n"
	if err := os.WriteFile(filepath.Join(root, "nginx.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	got, body := scanAlice(t, newTestServer(t, "tok"))
	if got.Count != 0 || got.Listed == nil || got.SiteGap == nil || !strings.Contains(*got.SiteGap, "csm doctor") {
		t.Errorf("scan = %s, want no finding and the gap", body)
	}
}

func TestScanAccountAnswerOnPanelHost(t *testing.T) {
	ownedPlainHostSites(t)
	panel := platform.PanelCPanel
	platform.ResetForTest()
	if !platform.SetOverrides(platform.Overrides{Panel: &panel}) {
		t.Fatal("panel fixture refused")
	}
	if got, body := scanAlice(t, newTestServer(t, "tok")); got.Listed != nil || got.SiteGap != nil {
		t.Errorf("scan = %s, want the answer without fields for found sites", body)
	}
}

// The scan form offers a site owner without a home. A list that is only
// partly readable is still useful; an empty one would hide the problem.
func TestAccountsListSiteOwners(t *testing.T) {
	root := ownedPlainHostSites(t)
	if err := os.MkdirAll(filepath.Join(root, "homes/bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, "tok")
	s.scanAccounts = checks.EnumerateScanAccounts
	list := func() (int, string) {
		w := httptest.NewRecorder()
		s.apiAccounts(w, httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil))
		return w.Code, w.Body.String()
	}
	if code, body := list(); code != http.StatusOK || !strings.Contains(body, "alice") || !strings.Contains(body, "bob") {
		t.Errorf("accounts = %d %s", code, body)
	}
	file := filepath.Join(root, "nginx.conf")
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{file}))
	if code, body := list(); code != http.StatusOK || !strings.Contains(body, "alice") {
		t.Errorf("without homes = %d %s", code, body)
	}
	t.Cleanup(checks.SetSiteOwnerForTest(func(uint32) (string, bool, error) { return "", false, nil }))
	if code, body := list(); code != http.StatusInternalServerError {
		t.Errorf("without any account = %d %s", code, body)
	}
}
