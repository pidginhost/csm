//go:build linux

package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/emailav"
)

// A message the operator released is delivered even though the same signature
// still matches. A changed body is scanned as usual.
func TestReleasedMessageIsNotQuarantinedAgain(t *testing.T) {
	const id = "1aBcDe-RELE00-XX"
	for _, mode := range []string{"open", "tempfail"} {
		for _, changed := range []bool{false, true} {
			dir, base := t.TempDir(), t.TempDir()
			buildEximSpoolWithAttachment(t, dir, id)
			body, err := os.ReadFile(filepath.Join(dir, id+"-D"))
			if err != nil {
				t.Fatal(err)
			}
			if changed {
				body = append(body, 'x')
			}
			sum := sha256.Sum256(body)
			if err := os.Mkdir(filepath.Join(base, ".released"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(base, ".released", id), []byte(hex.EncodeToString(sum[:])), 0600); err != nil {
				t.Fatal(err)
			}

			sw, ch := extractWatcher(mode, inProcessExtractor{})
			sw.cfg.EmailAV.QuarantineInfected = true
			sw.quarantine = emailav.NewQuarantine(base)
			sw.orchestrator = emailav.NewOrchestrator([]emailav.Scanner{alwaysInfectedScanner{}}, 5*time.Second)
			responses := captureResponses(t)
			sw.handleSpoolEvent(bodyEvent(t, dir, id))

			want, findings := uint32(FAN_ALLOW), 0
			if changed {
				want, findings = FAN_DENY, 1
			}
			if got := responses(); len(got) != 1 || got[0].response != want {
				t.Fatalf("mode=%s changed=%v: responses %+v, want %d", mode, changed, got, want)
			}
			if got := findingsFor(takeFindings(ch), "email_malware"); len(got) != findings {
				t.Fatalf("mode=%s changed=%v: findings %+v, want %d", mode, changed, got, findings)
			}
		}
	}
}
