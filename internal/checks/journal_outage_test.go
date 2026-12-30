package checks

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

type journalOutageBlocker struct {
	outcomeStubBlocker
	fault error
}

func (b *journalOutageBlocker) JournalError() error { return b.fault }

// A block refused for want of a journal reached nothing: it is queued,
// costs no spray budget, and one notice stands for all of them.
func TestJournalOutageDefersBlocksWithOneNotice(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.MaxBlocksPerHour = 2
	setAutoBlockNow(t, time.Now())
	refused := fmt.Errorf("%w: disk full", firewall.ErrJournalUnavailable)
	b := &journalOutageBlocker{outcomeStubBlocker{outcome: firewall.BlockOutcomeNoop, err: refused}, refused}
	applyBlockTestSetup(t, b)
	notices := func(findings []alert.Finding) (n int) {
		for _, f := range AutoBlockIPs(cfg, findings) {
			if f.DedupKey == "firewall_journal" {
				n++
			}
		}
		return n
	}
	for range 3 {
		if n := notices([]alert.Finding{loginSprayFinding("192.0.2.100"), loginSprayFinding("192.0.2.101"), wafFinding("198.51.100.100")}); n != 1 {
			t.Fatalf("%d notices", n)
		}
		if s := loadBlockState(cfg.StatePath); s.LoginSprayBlocksThisHour != 0 || s.BlocksThisHour != 0 || len(s.Pending) != 3 || len(s.IPs) != 0 {
			t.Fatalf("state %+v", s)
		}
	}
	b.outcome, b.err, b.fault = firewall.BlockOutcomeLive, nil, nil
	if n := notices(nil); n != 0 || len(loadBlockState(cfg.StatePath).IPs) != 3 {
		t.Fatalf("after the outage: %d notices, state %+v", n, loadBlockState(cfg.StatePath))
	}
}
