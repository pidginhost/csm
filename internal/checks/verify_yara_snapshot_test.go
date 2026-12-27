package checks

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/yara"
)

type reverifySnapshotBackend struct {
	t       *testing.T
	wantSHA []string // one digest per expected scan, in order
	matches []yara.Match
	err     error
	calls   int
}

func (b *reverifySnapshotBackend) ScanBytes([]byte) []yara.Match {
	b.t.Fatal("re-verification used an unchecked scan")
	return nil
}

func (b *reverifySnapshotBackend) ScanBytesChecked(data []byte) ([]yara.Match, error) {
	if b.calls >= len(b.wantSHA) {
		b.t.Fatalf("unexpected scan of %d bytes", len(data))
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != b.wantSHA[b.calls] {
		b.t.Fatalf("scan %d digest = %s, want %s", b.calls, got, b.wantSHA[b.calls])
	}
	b.calls++
	return b.matches, b.err
}

func (*reverifySnapshotBackend) RuleCount() int { return 1 }
func (*reverifySnapshotBackend) Reload() error  { return nil }

// Large findings already carry a digest from the detection snapshot. A
// successful byte re-check must compare the entire scanned snapshot with it.
// A realtime finding also needs a clean scan of the parts realtime may have read.
func TestReverifyYARALargeSnapshot(t *testing.T) {
	prevConfig := config.Active()
	cfg := &config.Config{}
	cfg.Thresholds.FullScanMaxFileMB = 32
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prevConfig) })

	for _, check := range []string{"yara_match_realtime", "yara_match_scheduled"} {
		t.Run(check, func(t *testing.T) {
			for _, outcome := range []string{"unchanged", "changed", "matched", "scan_error"} {
				t.Run(outcome, func(t *testing.T) {
					root := t.TempDir()
					withQuarantineAllowedRoots(t, root)
					data := bytes.Repeat([]byte(" "), contentFingerprintMaxBytes+1)
					copy(data, "<?php /* benign content */")
					detectedSHA := fmt.Sprintf("%x", sha256.Sum256(data))
					if outcome == "changed" {
						data[len(data)-1] = '\n'
					}
					path := filepath.Join(root, "large.php")
					if err := os.WriteFile(path, data, 0o600); err != nil {
						t.Fatal(err)
					}
					parts := [][]byte{data}
					if check == "yara_match_realtime" && (outcome == "unchanged" || outcome == "changed") {
						parts = append(parts, data[:RealtimeCodeHeadBytes], data[:RealtimePageHeadBytes])
					}
					backend := &reverifySnapshotBackend{t: t}
					for _, part := range parts {
						backend.wantSHA = append(backend.wantSHA, fmt.Sprintf("%x", sha256.Sum256(part)))
					}
					if outcome == "matched" {
						backend.matches = []yara.Match{{RuleName: "test_hit"}}
					}
					if outcome == "scan_error" {
						backend.err = errors.New("worker unavailable")
					}
					prev := contentYARAScanner
					contentYARAScanner = func() yara.Backend { return backend }
					t.Cleanup(func() { contentYARAScanner = prev })

					got := reverifyContentFinding(VerifyInput{Check: check, Path: path, ContentSHA256: detectedSHA})
					if backend.calls != len(parts) {
						t.Fatalf("byte scans = %d, want %d: %+v", backend.calls, len(parts), got)
					}
					if got.Checked != (outcome != "scan_error") || got.Resolved != (outcome == "unchanged") || got.Demote {
						t.Fatalf("re-verification for %s = %+v", outcome, got)
					}
				})
			}
		})
	}
}
