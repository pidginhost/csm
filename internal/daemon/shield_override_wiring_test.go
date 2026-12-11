package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func stubAutoNeutralizeShieldOverrides(t *testing.T) *[]alert.Finding {
	t.Helper()
	var seen []alert.Finding
	orig := autoNeutralizeShieldOverrides
	autoNeutralizeShieldOverrides = func(_ *config.Config, fs []alert.Finding) ([]alert.Finding, []string) {
		var fixed []string
		for _, f := range fs {
			if f.Check == "php_shield_override" {
				seen = append(seen, f)
				fixed = append(fixed, f.Key())
			}
		}
		return nil, fixed
	}
	t.Cleanup(func() { autoNeutralizeShieldOverrides = orig })
	return &seen
}

func shieldOverrideFinding() alert.Finding {
	return alert.Finding{
		Severity:  alert.Warning,
		Check:     "php_shield_override",
		Message:   "PHP Shield switched off by a per-directory setting: /home/alice/public_html/.user.ini",
		FilePath:  "/home/alice/public_html/.user.ini",
		Timestamp: time.Now(),
	}
}

// Realtime and scheduled findings both reach dispatchBatch; a switched-back
// override leaves the Findings page.
func TestDispatchBatchNeutralizesShieldOverride(t *testing.T) {
	d := newTestDaemon(t)
	seen := stubAutoNeutralizeShieldOverrides(t)
	f := shieldOverrideFinding()
	d.store.SetLatestFindings([]alert.Finding{f})

	d.dispatchBatch([]alert.Finding{f})

	if len(*seen) != 1 {
		t.Fatalf("Shield response saw %+v, want the override", *seen)
	}
	if slices.ContainsFunc(d.store.LatestFindings(), func(x alert.Finding) bool { return x.Key() == f.Key() }) {
		t.Fatal("fixed override still on the Findings page")
	}
}

func TestRespondToInitialScanNeutralizesShieldOverride(t *testing.T) {
	d := newTestDaemon(t)
	seen := stubAutoNeutralizeShieldOverrides(t)
	f := shieldOverrideFinding()

	_, fixed := d.respondToInitialScan(&config.Config{}, []alert.Finding{f})

	if len(*seen) != 1 || !slices.Contains(fixed, f.Key()) {
		t.Fatalf("initial scan: response saw %+v, fixed %v", *seen, fixed)
	}
}

// Each scheduled scan drops chain entries whose plugin or setting is gone,
// only while the Shield is on.
func TestProcessScanFindingsPrunesPreludeList(t *testing.T) {
	d := newTestDaemon(t)
	calls := 0
	orig := syncPreludeList
	syncPreludeList = func(string) error { calls++; return nil }
	t.Cleanup(func() { syncPreludeList = orig })

	d.processScanFindings(&config.Config{}, nil, nil, "test")
	if calls != 0 {
		t.Fatalf("pruned with the Shield off: %d calls", calls)
	}
	cfg := &config.Config{}
	cfg.PHPShield.Enabled = true
	d.processScanFindings(cfg, nil, nil, "test")
	if calls != 1 {
		t.Fatalf("prune calls = %d, want 1", calls)
	}
}

// A daemon started with the Shield off puts back what the Shield response
// switched off; with the Shield on it leaves the settings alone.
func TestRestoreShieldOverridesWhenOff(t *testing.T) {
	calls := 0
	orig := restoreAllShieldOverrides
	restoreAllShieldOverrides = func(_ context.Context, statePath string) (int, error) {
		calls++
		return 1, nil
	}
	t.Cleanup(func() { restoreAllShieldOverrides = orig })

	cfg := &config.Config{StatePath: t.TempDir()}
	restorePHPShieldOverridesWhenOff(cfg)
	if calls != 0 {
		t.Fatal("restore ran with nothing recorded")
	}
	if err := os.WriteFile(filepath.Join(cfg.StatePath, "shield_overrides.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.PHPShield.Enabled = true
	restorePHPShieldOverridesWhenOff(cfg)
	cfg.PHPShield.Enabled = false
	restorePHPShieldOverridesWhenOff(cfg)
	if calls != 1 {
		t.Fatalf("restore calls = %d, want 1 (Shield off only)", calls)
	}
}

// The status snapshot names the files whose override still keeps the Shield
// off, for csm doctor.
func TestPHPShieldOffListsOpenOverrides(t *testing.T) {
	d := newTestDaemon(t)
	f := shieldOverrideFinding()
	d.store.SetLatestFindings([]alert.Finding{f, {Check: "obfuscated_php", FilePath: "/home/alice/public_html/x.php"}})
	if got := d.PHPShieldOff(); !slices.Equal(got, []string{f.FilePath}) {
		t.Fatalf("PHPShieldOff = %v", got)
	}
}
