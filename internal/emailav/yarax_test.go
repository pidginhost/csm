//go:build yara

package emailav

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	emime "github.com/pidginhost/csm/internal/mime"
	"github.com/pidginhost/csm/internal/yara"
)

// fakeBackend is a yara.Backend stand-in. The adapter under test is
// thin: all the YARA-X semantics live in internal/yara and are
// exercised by scanner_meta_test.go against real compiled rules.
// These tests therefore cover the adapter's own policy — severity
// default, file-read error handling, unavailable-backend handling —
// without re-verifying the YARA engine itself.
type fakeBackend struct {
	matches   []yara.Match
	ruleCount int
	scanned   [][]byte
}

func (f *fakeBackend) ScanFile(string, int) []yara.Match { return nil }
func (f *fakeBackend) ScanBytes(data []byte) []yara.Match {
	f.scanned = append(f.scanned, append([]byte(nil), data...))
	return f.matches
}
func (f *fakeBackend) Reload() error  { return nil }
func (f *fakeBackend) RuleCount() int { return f.ruleCount }

type activeSwapBackend struct {
	ruleCount int
	scanned   [][]byte
	swapTo    yara.Backend
}

func (b *activeSwapBackend) ScanFile(string, int) []yara.Match { return nil }
func (b *activeSwapBackend) ScanBytes(data []byte) []yara.Match {
	b.scanned = append(b.scanned, append([]byte(nil), data...))
	yara.SetActive(b.swapTo)
	return nil
}
func (b *activeSwapBackend) Reload() error  { return nil }
func (b *activeSwapBackend) RuleCount() int { return b.ruleCount }

func TestYaraXScannerNameAndAvailability(t *testing.T) {
	tests := []struct {
		name      string
		backend   yara.Backend
		wantName  string
		wantAvail bool
	}{
		{"nil backend", nil, "yara-x", false},
		{"zero rules", &fakeBackend{ruleCount: 0}, "yara-x", false},
		{"with rules", &fakeBackend{ruleCount: 42}, "yara-x", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewYaraXScanner(tt.backend)
			if got := s.Name(); got != tt.wantName {
				t.Errorf("Name() = %q, want %q", got, tt.wantName)
			}
			if got := s.Available(); got != tt.wantAvail {
				t.Errorf("Available() = %v, want %v", got, tt.wantAvail)
			}
		})
	}
}

func TestYaraXScannerScanCleanFileReturnsNoMatch(t *testing.T) {
	b := &fakeBackend{ruleCount: 1, matches: nil}
	s := NewYaraXScanner(b)
	tmp := filepath.Join(t.TempDir(), "clean.bin")
	if err := os.WriteFile(tmp, []byte("benign content"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(openPart(t, tmp))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if v.Infected {
		t.Errorf("Infected = true for clean file, want false")
	}
	if len(b.scanned) != 1 {
		t.Errorf("backend ScanBytes calls = %d, want 1", len(b.scanned))
	}
}

func TestYaraXScannerReadsSeverityFromMetadata(t *testing.T) {
	b := &fakeBackend{
		ruleCount: 1,
		matches: []yara.Match{{
			RuleName: "webshell_p0wny",
			Meta:     map[string]string{"severity": "critical", "description": "ignored here"},
		}},
	}
	s := NewYaraXScanner(b)
	tmp := filepath.Join(t.TempDir(), "sus.bin")
	if err := os.WriteFile(tmp, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(openPart(t, tmp))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !v.Infected {
		t.Error("Infected = false, want true")
	}
	if v.Signature != "webshell_p0wny" {
		t.Errorf("Signature = %q, want %q", v.Signature, "webshell_p0wny")
	}
	if v.Severity != "critical" {
		t.Errorf("Severity = %q, want %q (from metadata)", v.Severity, "critical")
	}
}

func TestYaraXScannerDefaultsSeverityWhenMetadataAbsent(t *testing.T) {
	// Rule authors sometimes ship rules without a severity key. The
	// adapter's fallback must be "high" so an unlabelled match never
	// disappears into the "warning" bucket that some alert routes
	// suppress. Kept as an explicit assertion so a future refactor
	// that changes the default surfaces here instead of in prod.
	b := &fakeBackend{
		ruleCount: 1,
		matches:   []yara.Match{{RuleName: "rule_without_severity"}},
	}
	s := NewYaraXScanner(b)
	tmp := filepath.Join(t.TempDir(), "match.bin")
	if err := os.WriteFile(tmp, []byte("anything"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(openPart(t, tmp))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if v.Severity != defaultSeverity {
		t.Errorf("Severity = %q, want %q (default when metadata absent)", v.Severity, defaultSeverity)
	}
}

func TestYaraXScannerEmptySeverityStringFallsBackToDefault(t *testing.T) {
	// An explicit empty "severity" string is treated the same as missing
	// — defensively, since a rule author writing severity="" almost
	// certainly did not mean "this match has no priority at all".
	b := &fakeBackend{
		ruleCount: 1,
		matches: []yara.Match{{
			RuleName: "test_rule",
			Meta:     map[string]string{"severity": ""},
		}},
	}
	s := NewYaraXScanner(b)
	tmp := filepath.Join(t.TempDir(), "match.bin")
	if err := os.WriteFile(tmp, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(openPart(t, tmp))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if v.Severity != defaultSeverity {
		t.Errorf("Severity = %q, want %q", v.Severity, defaultSeverity)
	}
}

func TestYaraXScannerScanErrorsOnUnreadablePart(t *testing.T) {
	s := NewYaraXScanner(&fakeBackend{ruleCount: 1})
	p := partFile(t, "x")
	_ = p.File.Close()
	if _, err := s.Scan(p); err == nil {
		t.Fatal("expected error reading a closed part")
	}
}

func TestYaraXScannerNilBackendReturnsError(t *testing.T) {
	s := NewYaraXScanner(nil)
	tmp := filepath.Join(t.TempDir(), "x.bin")
	if err := os.WriteFile(tmp, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Scan(openPart(t, tmp)); err == nil {
		t.Fatal("expected error when backend is nil")
	}
}

func TestActiveYaraXScannerFollowsBackendSwap(t *testing.T) {
	t.Cleanup(func() { yara.SetActive(nil) })

	yara.SetActive(&fakeBackend{ruleCount: 0})
	s := NewActiveYaraXScanner()
	if s.Available() {
		t.Fatal("precondition: zero-rule active backend should be unavailable")
	}

	b := &fakeBackend{ruleCount: 1}
	yara.SetActive(b)
	if !s.Available() {
		t.Fatal("active scanner did not pick up the later YARA backend")
	}

	tmp := filepath.Join(t.TempDir(), "x.bin")
	if err := os.WriteFile(tmp, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Scan(openPart(t, tmp)); err != nil {
		t.Fatalf("Scan with swapped active backend: %v", err)
	}
	if len(b.scanned) != 1 {
		t.Fatalf("new active backend was not used, scans=%d", len(b.scanned))
	}
}

func TestActiveYaraXScannerUsesScannedBackendForPostScanHealth(t *testing.T) {
	t.Cleanup(func() { yara.SetActive(nil) })

	b := &activeSwapBackend{
		ruleCount: 1,
		swapTo:    &fakeBackend{ruleCount: 0},
	}
	yara.SetActive(b)
	s := NewActiveYaraXScanner()

	tmp := filepath.Join(t.TempDir(), "x.bin")
	if err := os.WriteFile(tmp, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := s.Scan(openPart(t, tmp))
	if err != nil {
		t.Fatalf("Scan should use the scanned backend health, got error: %v", err)
	}
	if v.Infected {
		t.Fatal("clean scan reported infected")
	}
	if len(b.scanned) != 1 {
		t.Fatalf("scan backend was not used, scans=%d", len(b.scanned))
	}
}

// TestYaraXScannerErrorsWhenBackendBecomesUnavailableMidScan: when
// ScanBytes returns no matches, the adapter must also confirm the
// backend is still healthy. A worker crash mid-scan (RuleCount drops
// to 0) would otherwise look identical to a clean file, and the
// caller would route the message as "no malware" while CSM was
// actually scanning nothing.
func TestYaraXScannerErrorsWhenBackendBecomesUnavailableMidScan(t *testing.T) {
	b := &dyingBackend{}
	s := NewYaraXScanner(b)
	tmp := filepath.Join(t.TempDir(), "x.bin")
	if err := os.WriteFile(tmp, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Scan(openPart(t, tmp)); err == nil {
		t.Fatal("expected fail-closed error when backend went unavailable during scan")
	}
}

// dyingBackend reports healthy at first (so the adapter constructs
// happily) but flips to RuleCount=0 after ScanBytes is invoked,
// modelling a worker crash or rule unload while a scan was in flight.
type dyingBackend struct {
	scanned int
}

func (b *dyingBackend) ScanFile(string, int) []yara.Match { return nil }
func (b *dyingBackend) ScanBytes(_ []byte) []yara.Match {
	b.scanned++
	return nil
}
func (b *dyingBackend) Reload() error { return nil }
func (b *dyingBackend) RuleCount() int {
	if b.scanned > 0 {
		return 0
	}
	return 1
}

type compileFailBackend struct {
	fakeBackend
	compileErr string
}

func (b *compileFailBackend) CompileError() string { return b.compileErr }

// No rules is a choice, rules that do not compile are a fault.
func TestYaraXScannerIdleOnlyWithoutRules(t *testing.T) {
	for _, tt := range []struct {
		name    string
		backend yara.Backend
		want    bool
	}{
		{"nil backend", nil, true},
		{"no rules", &fakeBackend{}, true},
		{"rules loaded", &fakeBackend{ruleCount: 1}, false},
		{"worker without rules", &compileFailBackend{}, true},
		{"rules do not compile", &compileFailBackend{compileErr: "syntax error"}, false},
	} {
		if got := NewYaraXScanner(tt.backend).Idle(); got != tt.want {
			t.Errorf("%s: Idle() = %v, want %v", tt.name, got, tt.want)
		}
	}
}

type pharPartBackend struct{ fakeBackend }

func (*pharPartBackend) ScanPharFDChecked(*os.File, int64) ([]yara.Match, error) {
	return []yara.Match{{RuleName: "proxy", Part: `member "b.php"`}}, nil
}

func TestYaraVerdictNamesPharMember(t *testing.T) {
	o := NewOrchestrator([]Scanner{NewYaraXScanner(&pharPartBackend{fakeBackend{ruleCount: 1}})}, 5*time.Second)
	for name, want := range map[string]string{"tool.phar": `proxy in member "b.php"`, "tool.txt": ""} {
		p := partFile(t, "part")
		res := o.ScanParts("msg", []emime.ExtractedPart{{Filename: name, Size: p.Size, File: p.File}}, false)
		got := ""
		if len(res.Findings) == 1 {
			got = res.Findings[0].Signature
		}
		if got != want || len(res.ErroredEngines) != 0 {
			t.Errorf("%s: signature %q, want %q (%+v)", name, got, want, res)
		}
	}
}
