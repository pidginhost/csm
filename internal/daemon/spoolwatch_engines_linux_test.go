//go:build linux

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// An engine without rules is no fault, but it cannot stand in for the one
// that is down either: nothing scans the mail, so tempfail defers it.
func TestOnlyUsableEngineDownFollowsFailMode(t *testing.T) {
	const id = "1aBcDe-DOWN02-XX"
	for mode, want := range map[string]uint32{"open": FAN_ALLOW, "tempfail": FAN_DENY} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			buildEximSpoolWithAttachment(t, dir, id)
			sw, _ := extractWatcher(mode, inProcessExtractor{})
			sw.orchestrator = emailav.NewOrchestrator([]emailav.Scanner{noEnginesAvailableScanner{}, emailav.NewYaraXScanner(nil)}, 5*time.Second)
			responses := captureResponses(t)
			sw.handleSpoolEvent(bodyEvent(t, dir, id))
			if got := responses(); len(got) != 1 || got[0].response != want {
				t.Fatalf("responses %+v, want %d", got, want)
			}
		})
	}
}

type hangingScanner struct{ cleanScanner }

func (hangingScanner) Name() string { return "stub-hang" }
func (hangingScanner) Scan(emailav.Part) (emailav.Verdict, error) {
	time.Sleep(200 * time.Millisecond)
	return emailav.Verdict{}, nil
}

// An engine that answers and then fails is not an engine that is down: the
// scan is incomplete although the other engine found nothing.
func TestFailingEngineFollowsFailMode(t *testing.T) {
	const id = "1aBcDe-FAIL00-XX"
	for name, failing := range map[string]emailav.Scanner{"error": erroringScanner{}, "timeout": hangingScanner{}} {
		for mode, want := range map[string]uint32{"open": FAN_ALLOW, "tempfail": FAN_DENY} {
			t.Run(name+" "+mode, func(t *testing.T) {
				dir := t.TempDir()
				buildEximSpoolWithAttachment(t, dir, id)
				sw, _ := extractWatcher(mode, inProcessExtractor{})
				sw.orchestrator = emailav.NewOrchestrator([]emailav.Scanner{cleanScanner{}, failing}, 50*time.Millisecond)
				responses := captureResponses(t)
				sw.handleSpoolEvent(bodyEvent(t, dir, id))
				if got := responses(); len(got) != 1 || got[0].response != want {
					t.Fatalf("responses %+v, want %d", got, want)
				}
			})
		}
	}
}

// Malware one engine found is reported and quarantined although the other
// engine did not finish. Without quarantine the message stays deferred.
func TestInfectedMailIsHandledWhenOtherEngineFails(t *testing.T) {
	const id = "1aBcDe-ERRO00-XX"
	for name, other := range map[string]emailav.Scanner{"error": erroringScanner{}, "timeout": hangingScanner{}} {
		for _, quarantine := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s quarantine=%v", name, quarantine), func(t *testing.T) {
				dir := t.TempDir()
				buildEximSpoolWithAttachment(t, dir, id)
				sw, ch := extractWatcher("tempfail", inProcessExtractor{})
				sw.cfg.EmailAV.QuarantineInfected = quarantine
				sw.quarantine = emailav.NewQuarantine(t.TempDir())
				sw.orchestrator = emailav.NewOrchestrator([]emailav.Scanner{alwaysInfectedScanner{}, other}, 50*time.Millisecond)
				responses := captureResponses(t)
				sw.handleSpoolEvent(bodyEvent(t, dir, id))
				if got := responses(); len(got) != 1 || got[0].response != FAN_DENY {
					t.Fatalf("responses %+v, want the open denied", got)
				}
				findings := takeFindings(ch)
				onlyFinding(t, findingsFor(findings, "email_malware"))
				deferred := findingsFor(findings, "email_av_degraded")
				msgs, err := sw.quarantine.ListMessages()
				if err != nil || (len(msgs) == 1) != quarantine || (len(deferred) == 0) != quarantine {
					t.Fatalf("quarantined %d, deferral findings %+v, error=%v", len(msgs), deferred, err)
				}
			})
		}
	}
}

func TestPartialMailStillScansRecoveredAttachments(t *testing.T) {
	const id = "1aBcDe-PART01-XX"
	dir := t.TempDir()
	buildEximSpoolWithAttachment(t, dir, id)
	path := filepath.Join(dir, id+"-H")
	header, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The conflicting header makes extraction partial. The preferred
	// reading still yields an attachment.
	if err = os.WriteFile(path, append(header, eximHdrLine(' ', "Content-Type: text/plain")...), 0600); err != nil {
		t.Fatal(err)
	}
	sw, ch := extractWatcher("tempfail", inProcessExtractor{})
	sw.cfg.EmailAV.QuarantineInfected = true
	sw.quarantine = emailav.NewQuarantine(t.TempDir())
	sw.orchestrator = emailav.NewOrchestrator([]emailav.Scanner{alwaysInfectedScanner{}}, time.Second)
	responses := captureResponses(t)
	sw.handleSpoolEvent(bodyEvent(t, dir, id))
	if got := responses(); len(got) != 1 || got[0].response != FAN_DENY {
		t.Fatalf("responses %+v, want the open denied", got)
	}
	meta, err := sw.quarantine.GetMessage(id)
	if err != nil || !meta.PartialScan || len(meta.Findings) != 1 {
		t.Errorf("partial quarantine = %+v, %v", meta, err)
	}
	onlyFinding(t, findingsFor(takeFindings(ch), "email_malware"))
}
