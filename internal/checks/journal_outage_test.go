package checks

import (
	"errors"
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
	for cycle, want := range []int{1, 0, 0} {
		if n := notices([]alert.Finding{loginSprayFinding("192.0.2.100"), loginSprayFinding("192.0.2.101"), wafFinding("198.51.100.100")}); n != want {
			t.Errorf("cycle %d: %d notices, want %d", cycle, n, want)
		}
		if s := loadBlockState(cfg.StatePath); s.LoginSprayBlocksThisHour != 0 || s.BlocksThisHour != 0 || len(s.Pending) != 3 || len(s.IPs) != 0 {
			t.Fatalf("state %+v", s)
		}
	}
	b.outcome, b.err, b.fault = firewall.BlockOutcomeLive, nil, nil
	if n := notices(nil); n != 0 || len(loadBlockState(cfg.StatePath).IPs) != 3 {
		t.Fatalf("after the outage: %d notices, state %+v", n, loadBlockState(cfg.StatePath))
	}
	b.outcome, b.err, b.fault = firewall.BlockOutcomeNoop, refused, refused
	if n := notices([]alert.Finding{wafFinding("198.51.100.102")}); n != 1 {
		t.Fatalf("second outage: %d notices", n)
	}
}

func TestJournalOutageRequiresARefusal(t *testing.T) {
	cfg := pendingTestConfig(t)
	b := &journalOutageBlocker{fault: firewall.ErrJournalUnavailable}
	applyBlockTestSetup(t, b)
	if got := AutoBlockIPs(cfg, nil); len(got) != 0 {
		t.Fatalf("reported deferred blocks on an idle scan: %+v", got)
	}
}

func TestJournalOutageIncidentAndScanShareOneNotice(t *testing.T) {
	cfg := pendingTestConfig(t)
	b := &outcomeStubBlocker{outcome: firewall.BlockOutcomeNoop, err: firewall.ErrJournalUnavailable}
	applyBlockTestSetup(t, b)
	req := ApplyBlockRequest{IP: "192.0.2.33", TTL: time.Hour, Source: BlockSourceIncident}
	res, err := ApplyBlock(cfg, req)
	if !errors.Is(err, firewall.ErrJournalUnavailable) || res.Outcome != firewall.BlockOutcomeNoop ||
		len(res.Findings) != 1 || res.Findings[0].DedupKey != "firewall_journal" || res.Findings[0].Severity != alert.Warning {
		t.Fatalf("incident: %+v, %v", res, err)
	}
	if got := AutoBlockIPs(cfg, []alert.Finding{wafFinding("198.51.100.100")}); len(got) != 0 {
		t.Fatalf("duplicate scan notice: %+v", got)
	}
	b.outcome, b.err = firewall.BlockOutcomeLive, nil
	if got := AutoBlockIPs(cfg, nil); len(got) != 1 || got[0].Severity != alert.Critical {
		t.Fatalf("queued scan: %+v", got)
	}
	b.outcome, b.err = firewall.BlockOutcomeNoop, firewall.ErrJournalUnavailable
	res, err = ApplyBlock(cfg, req)
	if !errors.Is(err, b.err) || len(res.Findings) != 1 || res.Findings[0].DedupKey != "firewall_journal" {
		t.Fatalf("second incident: %+v, %v", res, err)
	}
}

type unavailableExtensionBlocker struct{ outcomeStubBlocker }

func (b *unavailableExtensionBlocker) LengthenBlockWithFindingID(ip, _, _ string, _ time.Duration) (firewall.BlockOutcome, error) {
	b.promoted = append(b.promoted, ip)
	return firewall.BlockOutcomeNoop, firewall.ErrJournalUnavailable
}

func TestJournalOutageDuringExtensionKeepsOriginalBlock(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock, cfg.AutoResponse.PermBlockCount = true, 2
	b := &unavailableExtensionBlocker{outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}}
	applyBlockTestSetup(t, b)
	req := ApplyBlockRequest{IP: "203.0.113.17", TTL: time.Hour, Source: BlockSourceChallenge}
	if _, err := ApplyBlock(cfg, req); err != nil {
		t.Fatal(err)
	}
	res, err := ApplyBlock(cfg, req)
	if err != nil || len(b.promoted) != 1 || res.Outcome != firewall.BlockOutcomeLive ||
		len(res.Findings) != 2 || res.Findings[0].Severity != alert.Critical || res.Findings[1].DedupKey != "firewall_journal" {
		t.Fatalf("extension: %+v, %v, attempts %v", res, err, b.promoted)
	}
	if rows := loadBlockState(cfg.StatePath).IPs; len(rows) != 2 || rows[1].ExpiresAt.Sub(rows[1].BlockedAt) != req.TTL {
		t.Fatalf("recorded an extension: %+v", rows)
	}
}

type unavailableRangeBlocker struct {
	*netblockBlocker
	attempts []string
}

func (b *unavailableRangeBlocker) BlockSubnet(cidr, _ string, _ time.Duration) error {
	b.attempts = append(b.attempts, cidr)
	return firewall.ErrJournalUnavailable
}

func TestJournalOutageRangeNotice(t *testing.T) {
	const cidr = "203.0.113.0/24"
	for _, tc := range []struct {
		name     string
		findings []alert.Finding
	}{
		{"mail", []alert.Finding{{Check: "mail_subnet_spray", Severity: alert.Critical, Message: "mail auth spray from " + cidr}}},
		{"crawl", []alert.Finding{{Check: "http_asn_crawl", Severity: alert.Critical, Message: "distributed crawl", CIDRs: []string{cidr}}}},
		{"netblock", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := netblockWindowConfig(t)
			b := &unavailableRangeBlocker{netblockBlocker: newNetblockBlocker()}
			applyBlockTestSetup(t, b)
			if tc.findings == nil {
				for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
					b.live[ip] = struct{}{}
				}
			}
			first := AutoBlockIPs(cfg, tc.findings)
			next := AutoBlockIPs(cfg, tc.findings)
			if len(b.attempts) != 2 || b.attempts[0] != cidr || b.attempts[1] != cidr ||
				len(first) != 1 || first[0].DedupKey != "firewall_journal" || len(next) != 0 {
				t.Fatalf("requests %v, reports %+v then %+v", b.attempts, first, next)
			}
			if state := loadBlockState(cfg.StatePath); state.BlocksThisHour != 0 || state.LoginSprayBlocksThisHour != 0 {
				t.Fatalf("refused range charged: %+v", state)
			}
		})
	}
}
