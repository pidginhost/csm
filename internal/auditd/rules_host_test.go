package auditd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// auditctl rejects a watch whose parent directory is missing and stops
// there, so one cPanel-only path left every later rule unloaded on hosts
// without cPanel.

func TestRenderRulesDropsOnlyWatchesUnderMissingDirectories(t *testing.T) {
	got := renderRules(func(dir string) bool { return dir != "/var/cpanel/authn" })
	if strings.Contains(got, "/var/cpanel/") {
		t.Fatal("watch under a missing directory was kept")
	}
	want := strings.Replace(rules, "-w /var/cpanel/authn/api_tokens_v2/ -p wa -k csm_whm_api_tokens\n", "", 1)
	if got != want {
		t.Fatalf("other rules changed:\n%s", got)
	}
}

func TestRenderRulesKeepsEveryRuleWhenDirectoriesExist(t *testing.T) {
	if got := renderRules(func(string) bool { return true }); got != rules {
		t.Fatalf("rules changed:\n%s", got)
	}
}

func TestRenderRulesKeepsSyscallRules(t *testing.T) {
	got := renderRules(func(string) bool { return false })
	if strings.Contains(got, "\n-w ") {
		t.Fatal("watch kept although no directory exists")
	}
	if strings.Count(got, "-k csm_af_alg_socket") != 2 {
		t.Fatal("syscall rules must not depend on directories")
	}
}

func TestPackagedRulesWatchNoCPanelPath(t *testing.T) {
	// The package also installs on hosts without cPanel; the daemon adds
	// cPanel watches where cPanel exists.
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "packaging", "csm.audit.rules"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "/var/cpanel/") || strings.Contains(string(body), "/usr/local/cpanel/") {
		t.Fatal("packaged audit rules watch a cPanel-only path")
	}
}

func TestRootPersistenceAuditRulesMatch(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "packaging", "csm.audit.rules"))
	if err != nil {
		t.Fatal(err)
	}
	// The package omits the panel-only watch. Host rendering needs just
	// the parent of an optional file to install a watch for its creation.
	rendered := renderRules(func(parent string) bool { return parent != "/var/cpanel/authn" })
	watches := func(text string) []string {
		var lines []string
		for line := range strings.SplitSeq(text, "\n") {
			if strings.HasPrefix(line, "-w ") {
				lines = append(lines, line)
			}
		}
		return lines
	}
	if !slices.Equal(watches(string(body)), watches(rendered)) {
		t.Fatal("packaged and deployed file watches differ")
	}
	got := renderRules(func(parent string) bool { return parent == "/etc" || parent == "/root" })
	for _, path := range []string{"/etc/ld.so.preload", "/etc/anacrontab", "/root/.zlogin"} {
		if !strings.Contains(got, "-w "+path+" -p wa ") {
			t.Errorf("missing creation watch for %s", path)
		}
	}
	if strings.Contains(got, "-w /etc/systemd/system/") || !strings.Contains(got, "csm_af_alg_socket") {
		t.Fatal("missing parent must not interrupt later rules")
	}
}
