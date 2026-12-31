package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A corrupt on-disk state file must not be discarded silently. Each loader
// below previously swallowed the json.Unmarshal error and returned an empty
// value, so an operator whose blocked_ips.json / permblock_tracker.json /
// firewall state.json got truncated lost the data with no signal. These tests
// pin a warning to stderr naming the offending file.

func TestLoadBlockStateWarnsOnCorruptJSON(t *testing.T) {
	old := osFS
	osFS = realOS{}
	t.Cleanup(func() { osFS = old })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, blockStateFile), []byte("{ not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := captureStderr(t, func() { loadBlockState(dir) })
	if !strings.Contains(out, blockStateFile) {
		t.Errorf("expected a warning naming %q on corrupt state; got %q", blockStateFile, out)
	}
}

func TestLoadPermBlockTrackerWarnsOnCorruptJSON(t *testing.T) {
	old := osFS
	osFS = realOS{}
	t.Cleanup(func() { osFS = old })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "permblock_tracker.json"), []byte("{ not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := captureStderr(t, func() { loadPermBlockTracker(dir) })
	if !strings.Contains(out, "permblock_tracker.json") {
		t.Errorf("expected a warning naming permblock_tracker.json on corrupt state; got %q", out)
	}
}

// A corrupt repeat-offender history is reported and started over, so
// escalation keeps working. Only a failed read keeps the file for a retry.
func TestPermBlockStrikeStartsOverOnCorruptTracker(t *testing.T) {
	old := osFS
	osFS = realOS{}
	t.Cleanup(func() { osFS = old })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "permblock_tracker.json"), []byte("{ not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	const ip = "203.0.113.90"
	var tracker *permBlockTracker
	out := captureStderr(t, func() { tracker = checkPermBlockEscalation(dir, ip, 1, time.Hour) })
	if tracker == nil {
		t.Fatal("a corrupt history stopped repeat-offender escalation")
	}
	if !strings.Contains(out, "permblock_tracker.json") {
		t.Errorf("expected a warning naming permblock_tracker.json; got %q", out)
	}
	if got := loadPermBlockTracker(dir).IPs[ip]; len(got) != 1 {
		t.Fatalf("history after starting over = %v, want one strike", got)
	}
}

func TestLoadAllBlockedIPsWarnsOnCorruptFirewallState(t *testing.T) {
	old := osFS
	osFS = realOS{}
	t.Cleanup(func() { osFS = old })

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "firewall"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "firewall", "state.json"), []byte("{ not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := captureStderr(t, func() { loadAllBlockedIPs(dir) })
	if !strings.Contains(out, "state.json") {
		t.Errorf("expected a warning naming firewall state.json on corrupt suppression state; got %q", out)
	}
}

func TestLoadAllBlockedIPsWarnsOnCorruptLegacyState(t *testing.T) {
	old := osFS
	osFS = realOS{}
	t.Cleanup(func() { osFS = old })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blocked_ips.json"), []byte("{ not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := captureStderr(t, func() { loadAllBlockedIPs(dir) })
	if !strings.Contains(out, "blocked_ips.json") {
		t.Errorf("expected a warning naming blocked_ips.json on corrupt suppression state; got %q", out)
	}
}

func TestStateLoadersDoNotWarnOnMissingFiles(t *testing.T) {
	old := osFS
	osFS = realOS{}
	t.Cleanup(func() { osFS = old })

	dir := t.TempDir()
	out := captureStderr(t, func() {
		loadBlockState(dir)
		loadPermBlockTracker(dir)
		loadAllBlockedIPs(dir)
	})
	if out != "" {
		t.Fatalf("missing state files should be a clean no-op; stderr = %q", out)
	}
}

func TestUnreadableRowsDoNotSuppressReputation(t *testing.T) {
	old := osFS
	osFS = realOS{}
	t.Cleanup(func() { osFS = old })
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "firewall"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"firewall/state.json": "{",
		"blocked_ips.json":    `{"ips":[{"ip":"192.0.2.62","expires_at":"2099-01-01T00:00:00Z"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var blocked map[string]bool
	warning := captureStderr(t, func() { blocked = loadAllBlockedIPs(dir) })
	if len(blocked) != 0 || !strings.Contains(warning, "unavailable") {
		t.Fatalf("suppressed %v with warning %q", blocked, warning)
	}
}
