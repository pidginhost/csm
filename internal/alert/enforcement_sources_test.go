package alert

import (
	"fmt"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

// Central enforcement and the abuse reporter are offered the enforcement set,
// deduplicated, whatever reaches the notification channels. Passive observers
// stay tied to notifications.
func TestEnforcementFindingsStayOffNotificationChannels(t *testing.T) {
	for _, notify := range []bool{false, true} {
		t.Run(fmt.Sprintf("notify=%t", notify), func(t *testing.T) {
			previousCentral, previousReport, previousBus := currentCentralHook(), currentReportHook(), FindingBus
			t.Cleanup(func() {
				SetCentralHook(previousCentral)
				SetReportHook(previousReport)
				FindingBus = previousBus
			})
			var central, report int
			SetCentralHook(func(f Finding) {
				central++
				if f.SourceIP != "192.0.2.50" || f.Timestamp.IsZero() {
					t.Errorf("central received invalid finding: %+v", f)
				}
			})
			SetReportHook(func(Finding) { report++ })
			bus := &stubBus{}
			FindingBus = bus
			f := Finding{Check: "smtp_bruteforce", SourceIP: "192.0.2.50", Severity: Critical}
			raw := Finding{Check: "email_auth_failure_realtime", SourceIP: "192.0.2.51", Severity: High}
			sources := []Finding{f, raw}
			enforcement := []Finding{f, f}
			var notifications []Finding
			if notify {
				notifications = []Finding{f}
			}
			if err := DispatchWithEnforcement(&config.Config{}, notifications, sources, enforcement); err != nil {
				t.Fatal(err)
			}
			if central != 1 || report != 1 || int(bus.publishCount.Load()) != len(notifications) {
				t.Fatalf("central=%d report=%d bus=%d; want 1/1/%d", central, report, bus.publishCount.Load(), len(notifications))
			}
			if !enforcement[0].Timestamp.IsZero() || !sources[0].Timestamp.IsZero() || (notify && !notifications[0].Timestamp.IsZero()) {
				t.Fatal("dispatch changed caller-owned findings")
			}
		})
	}
}

func TestReportingIncludesNewFindingsBeforeNotificationPolicy(t *testing.T) {
	previousCentral, previousReport := currentCentralHook(), currentReportHook()
	t.Cleanup(func() {
		SetCentralHook(previousCentral)
		SetReportHook(previousReport)
	})
	var central, reported []string
	SetCentralHook(func(f Finding) { central = append(central, f.Check) })
	SetReportHook(func(f Finding) {
		if f.Timestamp.IsZero() {
			t.Errorf("%s reached reporting without a timestamp", f.Check)
		}
		reported = append(reported, f.Check)
	})
	both := Finding{Check: "ftp_bruteforce"}
	muted := Finding{Check: "smtp_bruteforce"}
	late := Finding{Check: "pam_bruteforce"}
	findings := []Finding{both, late, late}
	enforcement := []Finding{muted, both, muted}
	repeat := []Finding{{Check: "webmail_bruteforce"}}
	err := DispatchWithNotificationFilter(&config.Config{}, findings, []Finding{{Check: "audit_only"}},
		enforcement, repeat, func([]Finding) []Finding { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(central, []string{muted.Check, both.Check}) {
		t.Errorf("central got %v, want only current enforcement findings", central)
	}
	if !slices.Equal(reported, []string{muted.Check, both.Check, late.Check}) {
		t.Errorf("reported %v, want each new finding once", reported)
	}
}
