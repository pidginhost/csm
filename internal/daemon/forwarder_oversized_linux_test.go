package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestForwarderWatcherReportsOversizedFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a file owned by an account")
	}
	dir := t.TempDir()
	old := valiasesDir
	valiasesDir = dir
	t.Cleanup(func() { valiasesDir = old })
	path := filepath.Join(dir, "example.com")
	if err := os.WriteFile(path, []byte("info: user@example.net\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 1<<30); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	alerts := make(chan alert.Finding, 4)
	(&ForwarderWatcher{alertCh: alerts}).handleFileChange("example.com")
	close(alerts)
	for f := range alerts {
		if f.Check == "email_suspicious_forwarder" && strings.Contains(f.Message, "too large") {
			return
		}
	}
	t.Error("oversized forwarder file was not reported")
}

func TestForwarderWatcherAuditedDomain(t *testing.T) {
	db := withMailboxStore(t)
	if err := db.SetMetaString("email:fwd_last_refresh", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	withValiasesDir(t, dir)
	const domain = "example.com"
	if err := os.WriteFile(filepath.Join(dir, domain), []byte("info: user@example.net\n"), 0600); err != nil {
		t.Fatal(err)
	}
	alerts := make(chan alert.Finding, 4)
	fw := &ForwarderWatcher{alertCh: alerts}
	fw.handleFileChange(domain)
	fw.handleFileChange(domain)
	if len(alerts) != 1 || (<-alerts).Check != "email_suspicious_forwarder" {
		t.Fatal("expected one alert for the new file after a completed audit")
	}
}

func TestDomainReadersRefuseDevices(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(os.DevNull, filepath.Join(root, "main")); err != nil {
		t.Fatal(err)
	}
	if _, err := newUserDomainsResolverWithRoot(root, 0).Domains("."); err == nil {
		t.Error("accepted a device as account data")
	}
	old := localDomainPaths
	localDomainPaths = []string{os.DevNull}
	t.Cleanup(func() { localDomainPaths = old })
	if _, ok := readLocalDomains(); ok {
		t.Error("accepted a device as a domain list")
	}
}
