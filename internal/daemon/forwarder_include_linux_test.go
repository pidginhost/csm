package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

func TestForwarderWatcherReportsIncludeOnce(t *testing.T) {
	db := withMailboxStore(t)
	if err := db.SetMetaString("email:fwd_last_refresh", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SetAccountOwnerLookupForTest(func(string) (string, bool) { return "", false }))
	dir := t.TempDir()
	withValiasesDir(t, dir)
	const domain = "example.com"
	content := []byte("info: :include:/nonexistent/list\n")
	if err := os.WriteFile(filepath.Join(dir, domain), content, 0600); err != nil {
		t.Fatal(err)
	}
	alerts := make(chan alert.Finding, 4)
	fw := &ForwarderWatcher{alertCh: alerts}
	fw.handleFileChange(domain)
	if len(alerts) != 1 {
		t.Fatalf("%d findings, want one for the include that cannot be checked", len(alerts))
	}
	if f := <-alerts; f.Check != "email_suspicious_forwarder" || !strings.Contains(f.Message, "info@example.com -> :include:/nonexistent/list") ||
		!strings.Contains(f.Details, "could not be checked") {
		t.Errorf("finding = %+v", f)
	}
	// The scheduled audit compares with what the watcher reported.
	entries, err := checks.ParseValiasEntries(strings.NewReader(string(content)), domain)
	if err != nil {
		t.Fatal(err)
	}
	key, _, isNew := checks.ValiasIncludeState(db, domain, checks.ExpandValiasIncludes(entries, domain))
	if key == "" || isNew {
		t.Errorf("key = %q, new = %v: the audit would report the include again", key, isNew)
	}
}
