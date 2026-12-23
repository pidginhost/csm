package webui

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

// Accounts live under the platform's account roots (/home on cPanel,
// /var/www/vhosts on Plesk), not only /home.
func TestAccountDetailMatchesEveryAccountRoot(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	rootA, rootB := t.TempDir(), t.TempDir()
	s.accountRoots = func() []string { return []string{rootA, rootB} }
	path := filepath.Join(rootB, "alice", "httpdocs", "x.php")
	now := time.Now()
	findings := []alert.Finding{
		{Severity: alert.High, Check: "webshell", Message: "Webshell in " + path, FilePath: path, Timestamp: now},
		{Severity: alert.High, Check: "webshell", Message: "Webshell in " + filepath.Join(rootB, "bob", "x.php"), Timestamp: now},
	}
	s.store.SetLatestFindings(findings)
	s.store.AppendHistory(findings)

	w := httptest.NewRecorder()
	s.apiAccountDetail(w, httptest.NewRequest(http.MethodGet, "/?name=alice", nil))
	var data struct {
		Findings []struct{ Message string } `json:"findings"`
		History  []struct{ Message string } `json:"history"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Findings) != 1 || !strings.Contains(data.Findings[0].Message, path) {
		t.Errorf("findings = %+v, want alice's finding under the second root", data.Findings)
	}
	if len(data.History) != 1 {
		t.Errorf("history = %+v, want alice's finding under the second root", data.History)
	}
}

// The account page lists quarantined files from the quarantine directory the
// rest of the UI uses, not a second hard-coded copy of its path.
func TestAccountDetailReadsTheQuarantineDirectory(t *testing.T) {
	s := newTestServer(t, "tok")
	old := quarantineDir
	quarantineDir = t.TempDir()
	t.Cleanup(func() { quarantineDir = old })
	root := t.TempDir()
	s.accountRoots = func() []string { return []string{root} }
	meta, err := json.Marshal(map[string]any{
		"original_path":  filepath.Join(root, "alice", "public_html", "shell.php"),
		"size":           10,
		"reason":         "webshell",
		"quarantined_at": time.Now().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(quarantineDir, "20260923-000000_shell.php.meta"), meta, 0o600); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.apiAccountDetail(w, httptest.NewRequest(http.MethodGet, "/?name=alice", nil))
	var data struct {
		Quarantined []struct {
			OriginalPath string `json:"original_path"`
		} `json:"quarantined"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Quarantined) != 1 {
		t.Fatalf("quarantined = %+v, want alice's file", data.Quarantined)
	}
}

func TestAccountPageShowsTheAccountHome(t *testing.T) {
	s := newTestServerWithTemplates(t, "tok")
	rootA, rootB := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(rootB, "alice"), 0o700); err != nil {
		t.Fatal(err)
	}
	s.accountRoots = func() []string { return []string{rootA, rootB} }
	s.templates["account.html"] = template.Must(template.New("account.html").Parse("{{.HomeDir}}"))

	w := httptest.NewRecorder()
	s.handleAccount(w, httptest.NewRequest(http.MethodGet, "/account?name=alice", nil))
	if got, want := strings.TrimSpace(w.Body.String()), filepath.Join(rootB, "alice"); got != want {
		t.Fatalf("HomeDir = %q, want %q", got, want)
	}
}

// The scan dropdown offers the accounts a server-wide scan would cover.
func TestAPIAccountsListsTheScanAccounts(t *testing.T) {
	s := newTestServer(t, "tok")
	s.scanAccounts = func(context.Context, *config.Config) ([]string, error) { return []string{"alice", "bob"}, nil }
	w := httptest.NewRecorder()
	s.apiAccounts(w, httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil))
	var got []string
	decodeItems(t, w.Body.Bytes(), &got)
	if strings.Join(got, ",") != "alice,bob" {
		t.Fatalf("accounts = %v, want alice,bob", got)
	}

	s.scanAccounts = func(context.Context, *config.Config) ([]string, error) { return nil, errors.New("registry unreadable") }
	w = httptest.NewRecorder()
	s.apiAccounts(w, httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 when the inventory cannot be read", w.Code)
	}
}

func TestAccountDetailResolvesRootAliasesAndRecordedOwners(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	// The temp dir can itself sit behind a symlink (/var on macOS).
	realRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(t.TempDir(), "homes")
	if err = os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}
	s.accountRoots = func() []string { return []string{linkRoot + "/"} }
	old := quarantineDir
	quarantineDir = t.TempDir()
	t.Cleanup(func() { quarantineDir = old })
	path := filepath.Join(realRoot, "alice", "httpdocs", "missing.php")
	findings := []alert.Finding{
		{Check: "webshell", Message: "canonical path", FilePath: path, Timestamp: time.Now()},
		{Check: "email_php_relay_abuse", Message: "mail owner", CPUser: "alice", Timestamp: time.Now()},
		{Check: "wp_core_unverified", Message: "recorded owner", TenantID: "alice", Timestamp: time.Now()},
		{Check: "webshell", Message: "another tenant " + filepath.Join(linkRoot, "alice", "a.php"), TenantID: "bob", Timestamp: time.Now()},
		{Check: "webshell", Message: "neighbor", FilePath: filepath.Join(realRoot, "alice2", "x.php"), Timestamp: time.Now()},
	}
	s.store.SetLatestFindings(findings)
	s.store.AppendHistory(findings)
	meta, err := json.Marshal(map[string]any{"original_path": path, "reason": "webshell", "quarantined_at": time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(quarantineDir, "sample.meta"), meta, 0o600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiAccountDetail(w, httptest.NewRequest(http.MethodGet, "/?name=alice", nil))
	var data struct {
		Findings    []struct{ Message string } `json:"findings"`
		History     []struct{ Message string } `json:"history"`
		Quarantined []struct {
			OriginalPath string `json:"original_path"`
		} `json:"quarantined"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Findings) != 3 || len(data.History) != 3 || len(data.Quarantined) != 1 {
		t.Fatalf("got %+v; want three owned findings and one quarantined file", data)
	}
	for _, f := range data.Findings {
		if strings.HasPrefix(f.Message, "another tenant") || f.Message == "neighbor" {
			t.Errorf("included unrelated finding: %s", f.Message)
		}
	}
	for _, f := range data.History {
		if strings.HasPrefix(f.Message, "another tenant") || f.Message == "neighbor" {
			t.Errorf("included unrelated history: %s", f.Message)
		}
	}
	if data.Quarantined[0].OriginalPath != path {
		t.Errorf("quarantine = %+v", data.Quarantined)
	}
}

// A file whose original is back byte-identical is hidden on the Quarantine
// page; the account page follows the same rule so the two lists agree.
func TestAccountDetailHidesFilesRestoredIdentical(t *testing.T) {
	s := newTestServer(t, "tok")
	old := quarantineDir
	quarantineDir = t.TempDir()
	t.Cleanup(func() { quarantineDir = old })
	root := t.TempDir()
	s.accountRoots = func() []string { return []string{root} }
	if err := os.MkdirAll(filepath.Join(root, "alice", "public_html"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct{ id, live string }{{"same", "<?php echo 1;"}, {"changed", "<?php echo 2;"}} {
		original := filepath.Join(root, "alice", "public_html", f.id+".php")
		meta, err := json.Marshal(map[string]any{"original_path": original, "reason": "webshell", "quarantined_at": time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		archive := filepath.Join(quarantineDir, "20260923-000000_"+f.id+".php")
		for p, b := range map[string][]byte{archive: []byte("<?php echo 1;"), archive + ".meta": meta, original: []byte(f.live)} {
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	w := httptest.NewRecorder()
	s.apiAccountDetail(w, httptest.NewRequest(http.MethodGet, "/?name=alice", nil))
	var data struct {
		Quarantined []struct {
			OriginalPath string `json:"original_path"`
		} `json:"quarantined"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Quarantined) != 1 || !strings.HasSuffix(data.Quarantined[0].OriginalPath, "changed.php") {
		t.Fatalf("quarantined = %+v, want only the file whose original differs", data.Quarantined)
	}
}

// accountForPath names the account a path belongs to by the platform's
// account roots, symlinked roots included, so the Quarantine page can filter
// by account on every platform.
func TestAccountForPath(t *testing.T) {
	// The temp dir can itself sit behind a symlink (/var on macOS).
	realRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(t.TempDir(), "vhosts")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, "tok")
	s.accountRoots = func() []string { return []string{linkRoot + "/"} }
	roots := s.accountRootDirs()
	for path, want := range map[string]string{
		filepath.Join(linkRoot, "alice", "httpdocs", "x.php"): "alice",
		filepath.Join(realRoot, "bob", "x.php"):               "bob",
		filepath.Join(linkRoot, "x.php"):                      "",
		linkRoot + "2/carol/x.php":                            "",
		"/etc/passwd":                                         "",
	} {
		if got := accountForPath(path, roots); got != want {
			t.Errorf("accountForPath(%q) = %q, want %q", path, got, want)
		}
	}
}

// cPanel places accounts on sibling home volumes (/home2, /home3). The
// account page lists their quarantined files and shows their real home.
func TestAccountDetailCoversSiblingHomeVolumes(t *testing.T) {
	s := newTestServerWithTemplates(t, "tok")
	old := quarantineDir
	quarantineDir = t.TempDir()
	t.Cleanup(func() { quarantineDir = old })
	base := t.TempDir()
	home, home2 := filepath.Join(base, "home"), filepath.Join(base, "home2")
	if err := os.MkdirAll(filepath.Join(home2, "carol", "public_html"), 0o700); err != nil {
		t.Fatal(err)
	}
	s.accountRoots = func() []string { return []string{home} }
	oldVolumes := accountHomeVolumes
	accountHomeVolumes = func() []string { return []string{home2} }
	t.Cleanup(func() { accountHomeVolumes = oldVolumes })
	path := filepath.Join(home2, "carol", "public_html", "shell.php")
	meta, err := json.Marshal(map[string]any{"original_path": path, "reason": "webshell", "quarantined_at": time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(quarantineDir, "20260923-000000_shell.php.meta"), meta, 0o600); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.apiAccountDetail(w, httptest.NewRequest(http.MethodGet, "/?name=carol", nil))
	var data struct {
		Quarantined []struct {
			OriginalPath string `json:"original_path"`
		} `json:"quarantined"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Quarantined) != 1 || data.Quarantined[0].OriginalPath != path {
		t.Fatalf("quarantined = %+v, want carol's file on the sibling volume", data.Quarantined)
	}

	s.templates["account.html"] = template.Must(template.New("account.html").Parse("{{.HomeDir}}"))
	w = httptest.NewRecorder()
	s.handleAccount(w, httptest.NewRequest(http.MethodGet, "/account?name=carol", nil))
	if got, want := strings.TrimSpace(w.Body.String()), filepath.Join(home2, "carol"); got != want {
		t.Fatalf("HomeDir = %q, want %q", got, want)
	}
}

// The Quarantine page filters by account; a file under a custom root or a
// sibling home volume must name its owner too, not only /home/<user>/.
func TestQuarantineListNamesTheAccountOnEveryRoot(t *testing.T) {
	s := newTestServer(t, "tok")
	old := quarantineDir
	quarantineDir = t.TempDir()
	t.Cleanup(func() { quarantineDir = old })
	base := t.TempDir()
	custom, home2 := filepath.Join(base, "srv", "users"), filepath.Join(base, "home2")
	s.accountRoots = func() []string { return []string{custom} }
	oldVolumes := accountHomeVolumes
	accountHomeVolumes = func() []string { return []string{home2} }
	t.Cleanup(func() { accountHomeVolumes = oldVolumes })
	for name, path := range map[string]string{
		"20260923-000000_a.php": filepath.Join(custom, "dave", "public_html", "a.php"),
		"20260923-000001_b.php": filepath.Join(home2, "carol", "public_html", "b.php"),
		"20260923-000002_c.php": filepath.Join(base, "tmp", "c.php"),
	} {
		meta, err := json.Marshal(map[string]any{"original_path": path, "reason": "webshell", "quarantined_at": time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(quarantineDir, name+".meta"), meta, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	w := httptest.NewRecorder()
	s.apiQuarantine(w, httptest.NewRequest(http.MethodGet, "/api/v1/quarantine", nil))
	var data struct {
		Items []struct {
			ID      string `json:"id"`
			Account string `json:"account"`
		} `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatalf("body %s: %v", w.Body.String(), err)
	}
	entries := data.Items
	got := map[string]string{}
	for _, e := range entries {
		got[e.ID] = e.Account
	}
	want := map[string]string{"20260923-000000_a.php": "dave", "20260923-000001_b.php": "carol", "20260923-000002_c.php": ""}
	if len(got) != len(want) {
		t.Fatalf("entries = %+v, want %d", entries, len(want))
	}
	for id, account := range want {
		if got[id] != account {
			t.Errorf("%s account = %q, want %q", id, got[id], account)
		}
	}
}

func TestJailMountQuarantineAndAccountHistory(t *testing.T) {
	withCPanelPlatform(t)
	path := "/home/virtfs/alice/home/bob/site.php"
	roots := []string{"/home"}
	if account := accountForPath(path, roots); account != "" {
		t.Errorf("quarantine owner = %q", account)
	}
	for _, name := range []string{"virtfs", "bob"} {
		if accountFindingMatches(alert.Finding{FilePath: path, TenantID: name}, name, accountPathPrefixes(roots, name)) {
			t.Errorf("stored jail finding appears in %s history", name)
		}
		if accountFindingMatches(alert.Finding{Message: "found " + path}, name, accountPathPrefixes(roots, name)) {
			t.Errorf("jail file appears in %s history", name)
		}
	}
	// The original may already have been quarantined. Reject this name
	// independently of which parent directories still exist.
	if _, err := validateQuarantineRestorePath(path, roots); err == nil || !strings.Contains(err.Error(), "jailed-shell") {
		t.Errorf("restore error = %v, want jail refusal", err)
	}
}

// A link can lead out of the jail tree or into it, so the recorded path and
// the place it leads to are each checked.
func TestRestorePathRefusesJailBothWays(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	jail := filepath.Join(home, "virtfs")
	t.Cleanup(checks.SetJailMountRootsForTest([]string{jail}))
	for _, dir := range []string{"virtfs/bob", "alice"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"virtfs/alice": "alice", "bob": "virtfs/bob"} {
		if err := os.Symlink(filepath.Join(home, target), filepath.Join(home, link)); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]string{
		"virtfs/alice/x.php": "is inside a jailed-shell mount",
		"bob/x.php":          "resolves inside a jailed-shell mount",
	} {
		if _, err := validateQuarantineRestorePath(filepath.Join(home, path), []string{home}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	if _, err := validateQuarantineRestorePath(filepath.Join(home, "alice/x.php"), []string{home}); err != nil {
		t.Errorf("control: %v", err)
	}
}
