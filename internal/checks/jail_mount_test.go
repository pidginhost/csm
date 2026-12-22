package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// withJailMountRoots points the jail mount helpers at roots for a test.
func withJailMountRoots(t testing.TB, roots ...string) {
	t.Helper()
	old, oldKnown := jailMountRoots, knownJailMountRoots
	jailMountRoots = func() []string { return roots }
	knownJailMountRoots = jailMountRoots
	t.Cleanup(func() { jailMountRoots, knownJailMountRoots = old, oldKnown })
}

func TestInJailMount(t *testing.T) {
	withJailMountRoots(t, "/home/virtfs")
	cases := map[string]bool{
		"/home/virtfs":                         true,
		"/home/virtfs/":                        true,
		"/home/virtfs/alice/opt/alt/x.php":     true,
		"/home/virtfsx/public_html/index.php":  false,
		"/home/alice/public_html/virtfs/a.php": false,
		"/home/alice/home/virtfs/a.php":        false,
		"/home":                                false,
	}
	for path, want := range cases {
		if got := InJailMount(path); got != want {
			t.Errorf("InJailMount(%q) = %v, want %v", path, got, want)
		}
	}
}

// A panel's jailed-shell tree sits beside the account homes and bind-mounts
// the host's own /usr, /opt and /etc. Listing it as an account made every
// scanner read system files through it.
func TestScanHomeDirsExcludeJailMountRoot(t *testing.T) {
	home := t.TempDir()
	withPlatformHomeRoot(t, home)
	withJailMountRoots(t, filepath.Join(home, "virtfs"))
	for _, name := range []string{"alice", "virtfs"} {
		if err := os.Mkdir(filepath.Join(home, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := GetScanHomeDirs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "alice" {
		t.Fatalf("scan homes = %v, want only alice", entries)
	}
	homes, err := readAccountHomes()
	if err != nil {
		t.Fatal(err)
	}
	if len(homes) != 1 || homes[0].Name() != "alice" {
		t.Fatalf("account homes = %v, want only alice", homes)
	}
}

func TestAccountHomeGlobSkipsJailMountMatches(t *testing.T) {
	home := t.TempDir()
	withPlatformHomeRoot(t, home)
	jail := filepath.Join(home, "virtfs")
	withJailMountRoots(t, jail)
	for _, name := range []string{"virtfs", "alice[1]"} {
		if err := os.MkdirAll(filepath.Join(home, name, "blog"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, name, "blog", "site.conf"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Returning the right matches is insufficient if the glob has already
	// opened the mount. Observe both styles of filesystem enumeration.
	withMockOS(t, &mockOS{stat: os.Stat, lstat: os.Lstat, readDir: func(dir string) ([]os.DirEntry, error) {
		if InJailMount(dir) {
			t.Fatalf("listed jail %q", dir)
		}
		return os.ReadDir(dir)
	}, glob: func(pattern string) ([]string, error) {
		if InJailMount(pattern) || strings.HasPrefix(pattern, filepath.Join(home, "*")+"/") {
			t.Fatalf("glob crosses jail boundary: %s", pattern)
		}
		return filepath.Glob(pattern)
	}})
	pattern := "*/*/site.conf"
	want := []string{filepath.Join(home, "alice[1]", "blog", "site.conf")}
	got, err := accountHomeGlob(pattern)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("account configs = %v, %v; want %v", got, err, want)
	}
	got = cmsDiscover(context.Background(), "cms", pattern)
	if !slices.Equal(got, want) {
		t.Errorf("CMS configs = %v, want %v", got, want)
	}
	got, err = globDomlogs(filepath.Join(home, pattern))
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("logs = %v, %v; want %v", got, err, want)
	}
	cfg := &config.Config{AccountRoots: []string{filepath.Join(home, "*", "blog"), filepath.Join(jail, "blog")}}
	want = []string{filepath.Dir(want[0])}
	if got := ResolveScanWebRoots(cfg); !slices.Equal(got, want) {
		t.Errorf("web roots = %v, want %v", got, want)
	}
	if got, complete := resolveWebRootsChecked(context.Background(), cfg); !complete || !slices.Equal(got, want) {
		t.Errorf("checked roots = %v, %v; want %v, true", got, complete, want)
	}
}

func TestAccountRootOfRejectsJailMountPaths(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t, "/home/virtfs")
	if root, account, ok := accountRootOf("/home/virtfs/alice/usr/share/x.php"); ok {
		t.Fatalf("jail mount path resolved to account %q under %q", account, root)
	}
	if _, account, ok := accountRootOf("/home/alice/public_html/x.php"); !ok || account != "alice" {
		t.Fatalf("account path resolved to %q, ok=%v; want alice", account, ok)
	}
}

func TestFixPathRefusesJailMount(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t, "/home/virtfs")
	_, err := sanitizeFixPath("/home/virtfs/alice/opt/alt/php74/doc/x.php", []string{"/home"})
	if !errors.Is(err, errFileResponseRefused) {
		t.Fatalf("sanitizeFixPath error = %v, want a refusal", err)
	}
	if _, err := sanitizeFixPath("/home/alice/public_html/x.php", []string{"/home"}); err != nil {
		t.Fatalf("account path refused: %v", err)
	}
}

// The file below is a system file seen through the jail tree: moving it to
// quarantine removes it from the host.
func TestAutoQuarantineLeavesJailMountFilesInPlace(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	jail := filepath.Join(home, "virtfs")
	withAccountHomeRoots(t, home)
	withJailMountRoots(t, jail)
	qdir := t.TempDir()
	withAutoRespQuarantineDir(t, qdir)

	src := filepath.Join(jail, "alice", "opt", "alt", "php74", "doc", "wizard.php")
	if err := os.MkdirAll(filepath.Dir(src), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("<?php evil"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	findings := []alert.Finding{{
		Check:    "obfuscated_php",
		Severity: alert.Critical,
		FilePath: src,
		Message:  "Obfuscated/malicious PHP detected: " + src,
	}}
	actions := AutoQuarantineFiles(cfg, findings)
	alias := filepath.Join(home, "alias")
	if err := os.Symlink(filepath.Dir(src), alias); err != nil {
		t.Fatal(err)
	}
	findings[0].AutoFileResponseEvaluated = false
	findings[0].FilePath = filepath.Join(alias, filepath.Base(src))
	if notices := AutoQuarantineFiles(cfg, findings); len(notices) != 0 {
		t.Errorf("repeat jail refusal = %v", notices)
	}

	if _, err := os.Stat(src); err != nil {
		t.Fatalf("file under the jail mount was moved: %v", err)
	}
	for _, dir := range []string{qdir, cfg.StatePath} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("refusal wrote quarantine or budget state in %s: %v, %v", dir, entries, err)
		}
	}
	if len(actions) != 1 || actions[0].Check != "auto_response_paused" || actions[0].DedupKey != "jail_mount" {
		t.Fatalf("actions = %+v, want one jail_mount refusal notice", actions)
	}
}

func TestScopedAndRegisteredJailHomes(t *testing.T) {
	base := partitionedHost(t)
	home := filepath.Join(base, "home")
	jail := filepath.Join(home, "virtfs")
	if err := os.Mkdir(jail, 0700); err != nil {
		t.Fatal(err)
	}
	withJailMountRoots(t, jail, filepath.Join(base, "home2", "carol"))
	for _, account := range []string{"virtfs", "carol"} {
		if entries, _ := GetScanHomeDirs(ContextWithAccountScope(context.Background(), account)); len(entries) != 0 {
			t.Errorf("%s scan homes = %v", account, entries)
		}
		if got, err := ResolveAccountHomeDir(account); err == nil {
			t.Errorf("%s evidence home = %q", account, got)
		}
	}
	if got, err := EnumerateScanAccounts(nil); err != nil || !slices.Equal(got, []string{"alice"}) {
		t.Errorf("accounts = %v, %v", got, err)
	}
	if got := AccountHomeRoots(); !slices.Equal(got, []string{home}) {
		t.Errorf("volumes = %v", got)
	}
	if err := os.Mkdir(filepath.Join(home, "carol"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveAccountHomeDir("carol"); got != "" || err == nil {
		t.Errorf("used stale home for evidence: %q, %v", got, err)
	}
}

func TestRealtimeWebRootsRetainExplicitJailMapping(t *testing.T) {
	root := t.TempDir()
	withJailMountRoots(t, root)
	cfg := &config.Config{AccountRoots: []string{root}}
	if got := ResolveWebRoots(cfg); !slices.Equal(got, []string{root}) {
		t.Errorf("realtime mapping = %v, want %s", got, root)
	}
}

func TestJailMountFindingOwner(t *testing.T) {
	withJailMountRoots(t, "/home/virtfs")
	withAccountHomeRoots(t, "/home")
	path := "/home/virtfs/alice/home/bob/file.php"
	if got := extractUser(path); got != "unknown" {
		t.Errorf("CMS owner = %q", got)
	}
	if got := extractAccountFromFinding(alert.Finding{FilePath: path, TenantID: "virtfs"}); got != "" {
		t.Errorf("stored jail finding attributed to %q", got)
	}
	if got := accountFromHomePath(path); got != "" {
		t.Errorf("path owner = %q", got)
	}
	if got := wpInstallAccountRoot(path); got != "" {
		t.Errorf("WordPress home = %q", got)
	}
	if got := AccountFromFindingPaths(alert.Finding{FilePath: path, Details: "See /home/alice/log"}, []string{"/home"}); got != "" {
		t.Errorf("structured jail path attributed to %q", got)
	}
	if h, a := textHomeScope("/home/virtfs", "virtfs"); !h || a {
		t.Errorf("jail root scope = %v,%v", h, a)
	}
	if got := AccountFromFindingPaths(alert.Finding{Message: "found " + path}, []string{"/home"}); got != "" {
		t.Errorf("message owner = %q", got)
	}
	if got := accountNameInTextAt(path+" and /home/real/file", []string{"/home"}); got != "real" {
		t.Errorf("owner of next reference = %q", got)
	}
	if h, a := textHomeScope("found "+path, "bob"); !h || a {
		t.Errorf("nested jail path scope = %v,%v", h, a)
	}
}

func TestDirectFileResponsesRefuseJail(t *testing.T) {
	jail := t.TempDir()
	withJailMountRoots(t, jail)
	qdir := t.TempDir()
	withAutoRespQuarantineDir(t, qdir)
	src := filepath.Join(jail, "site.php")
	if err := os.WriteFile(src, []byte("ordinary file"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	if r := CleanInfectedFile(src); !r.Refused || !strings.Contains(r.Error, "jailed-shell") {
		t.Errorf("direct cleaner = %+v", r)
	}
	if _, ok := newCompanionAnchor(src, info, info.ModTime()); ok {
		t.Error("accepted a jail file as a companion sweep anchor")
	}
	link := filepath.Join(t.TempDir(), "alias")
	if err = os.Symlink(jail, link); err != nil {
		t.Fatal(err)
	}
	if err = quarantineTarget(filepath.Join(link, "site.php"), filepath.Join(qdir, "alias-copy"), info, QuarantineMeta{}); !errors.Is(err, errFileResponseRefused) {
		t.Errorf("aliased quarantine = %v, want refusal", err)
	}
	err = quarantineTarget(src, filepath.Join(qdir, "saved"), info, QuarantineMeta{})
	if !errors.Is(err, errFileResponseRefused) {
		t.Errorf("quarantine = %v, want refusal", err)
	}
	if data, err := os.ReadFile(src); err != nil || string(data) != "ordinary file" {
		t.Errorf("source changed: %q, %v", data, err)
	}
	if entries, err := os.ReadDir(qdir); err != nil || len(entries) != 0 {
		t.Errorf("unexpected backups: %v, %v", entries, err)
	}
}

func TestScheduledWalksPruneNestedJail(t *testing.T) {
	home := t.TempDir()
	jail := filepath.Join(home, "virtfs")
	withJailMountRoots(t, jail)
	for _, dir := range []string{jail, filepath.Join(home, "alice")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "error_log"), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	real := osFS
	withMockOS(t, &faultingYARADeepOS{OS: real, readDir: func(path string) ([]os.DirEntry, error) {
		if InJailMount(path) {
			t.Errorf("listed jail %s", path)
		}
		return real.ReadDir(path)
	}})
	ctx := context.Background()
	got, complete := walkExposureCandidates(ctx, home, 3)
	want := []string{filepath.Join(home, "alice", "error_log")}
	if !complete || !slices.Equal(got, want) {
		t.Errorf("exposure paths = %v, %v", got, complete)
	}
	var scan errorLogScan
	if !scanErrorLogs(ctx, home, 0, 3, nil, &scan) || len(scan.logs) != 1 || scan.logs[0].path != want[0] {
		t.Errorf("error logs = %v", scan.logs)
	}
	var findings []alert.Finding
	scanWPConfigs(context.Background(), home, home, "", &config.Config{}, 3, nil, &findings)
	findWPTransients(context.Background(), home, home, 1, 2, 3, nil, &findings)
	scanWPCronCandidates(ctx, home, home, "", 3, nil, map[string]wpCronCandidate{})
	if _, complete := collectPHPIniFilesContext(ctx, home, 3); !complete {
		t.Error("PHP configuration walk incomplete")
	}
	w := yaraDeepWalk{ctx: ctx, yaraConsumer: &deepScanConsumer{}, jsConsumer: &deepScanConsumer{}, phpConsumer: &deepScanConsumer{}}
	w.walk([]string{home})
}

func TestScheduledVhostsExcludeJail(t *testing.T) {
	withJailMountRoots(t, "/home/virtfs")
	data := "a.example: alice==r==main==a.example==/home/alice/public_html\n" +
		"b.example: bob==r==main==b.example==/home/virtfs/bob/www\n"
	vhosts, complete := parseUserdataDomainRootsChecked(data)
	if !complete || len(vhosts) != 1 || vhosts[0].user != "alice" {
		t.Fatalf("vhosts = %v, %v", vhosts, complete)
	}
}
