//go:build linux

package daemon

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/emailav"
)

type erroringScanner struct{ cleanScanner }

func (erroringScanner) Name() string { return "stub-error" }
func (erroringScanner) Scan(emailav.Part) (emailav.Verdict, error) {
	return emailav.Verdict{}, errors.New("size limit exceeded")
}

// With one of two engines down, mail is still scanned and the verdict of the
// working engine still decides, but the operator hears about the outage. The
// outage lasts, so it must not use up the report of another condition.
func TestOneEngineDownIsReported(t *testing.T) {
	const id = "1aBcDe-DOWN01-XX"
	for _, mode := range []string{"open", "tempfail"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			buildEximSpoolWithAttachment(t, dir, id)
			sw, ch := extractWatcher(mode, inProcessExtractor{})
			sw.orchestrator = emailav.NewOrchestrator([]emailav.Scanner{noEnginesAvailableScanner{}, cleanScanner{}, emailav.NewYaraXScanner(nil)}, 5*time.Second)
			responses := captureResponses(t)
			sw.handleSpoolEvent(bodyEvent(t, dir, id))
			if got := responses(); len(got) != 1 || got[0].response != FAN_ALLOW {
				t.Fatalf("responses %+v, want the message allowed", got)
			}
			f := onlyFinding(t, findingsFor(takeFindings(ch), "email_av_degraded"))
			if !strings.Contains(f.Message, "stub-down") || strings.Contains(f.Message, "yara-x") {
				t.Fatalf("message %q, want only the engine that is down named", f.Message)
			}

			sw.orchestrator = emailav.NewOrchestrator([]emailav.Scanner{noEnginesAvailableScanner{}, erroringScanner{}}, 5*time.Second)
			sw.handleSpoolEvent(bodyEvent(t, dir, id))
			got := findingsFor(takeFindings(ch), "email_av_degraded")
			if want := map[string]int{"open": 0, "tempfail": 1}[mode]; len(got) != want {
				t.Fatalf("findings %+v, want %d deferral reports and no repeat of the outage", got, want)
			}
		})
	}
}
