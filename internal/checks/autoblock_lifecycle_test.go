package checks

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

// A retry keeps the finding it answers and takes the current block length.
func TestAutoBlockRetryKeepsCauseAndUsesCurrentLength(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.BlockExpiry = "30m"
	b := &recordingRequestBlocker{fail: errors.New("engine unavailable")}
	applyBlockTestSetup(t, b)
	AutoBlockIPs(cfg, []alert.Finding{{Severity: alert.Critical, Check: "wp_login_bruteforce", SourceIP: "192.0.2.65", Message: "confirmed attack", Timestamp: time.Now()}})
	if state := loadBlockState(cfg.StatePath); len(state.Pending) != 1 || state.BlocksThisHour != 0 {
		t.Fatalf("failed block was counted or lost: %#v", state)
	}
	cfg.AutoResponse.BlockExpiry = "2h"
	b.fail = nil
	AutoBlockIPs(cfg, nil)
	if len(b.requests) != 2 || b.requests[0].TTL != 30*time.Minute || b.requests[1].TTL != 2*time.Hour ||
		b.requests[1].FindingID == "" || b.requests[1].FindingID != b.requests[0].FindingID {
		t.Fatalf("requests = %#v, want one cause and the current length", b.requests)
	}
	if state := loadBlockState(cfg.StatePath); len(state.Pending) != 0 || len(state.IPs) != 1 || state.BlocksThisHour != 1 {
		t.Fatalf("retry did not finish the candidate: %#v", state)
	}
}

// subnetRequestRecorder records range requests.
type subnetRequestRecorder struct {
	recordingRequestBlocker
	subnetErr error
}

func (b *subnetRequestRecorder) BlockSubnet(string, string, time.Duration) error {
	return errors.New("range block lost its request")
}

func (b *subnetRequestRecorder) BlockSubnetRequest(req firewall.ActionRequest) error {
	b.requests = append(b.requests, req)
	return b.subnetErr
}

func TestHistoryNetblockCarriesAutomaticIntent(t *testing.T) {
	b := &subnetRequestRecorder{}
	if err := callBlockSubnet(b, "192.0.2.0/24", "Auto-netblock", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	if len(b.requests) != 1 || !b.requests[0].Automatic || b.requests[0].FindingID != "" || b.requests[0].Target != "192.0.2.0/24" {
		t.Fatalf("history-only block request = %+v", b.requests)
	}
}

func (b *subnetRequestRecorder) IsBlocked(string) bool { return true }

func TestAutoSubnetAuditPendingRetainsAppliedFindings(t *testing.T) {
	for _, route := range []string{"smtp_subnet_spray", "mail_subnet_spray", "http_asn_crawl", "netblock"} {
		for _, tc := range []struct {
			name string
			err  error
			want int
		}{
			{name: "verified", err: firewall.ErrActionAuditPending, want: 1},
			{name: "unknown", err: firewall.ErrActionUnknown},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				cfg := pendingTestConfig(t)
				cfg.AutoResponse.MaxBlocksPerHour = 1
				b := &subnetRequestRecorder{subnetErr: tc.err}
				applyBlockTestSetup(t, b)
				finding := alert.Finding{Check: route, Severity: alert.Critical, Message: "confirmed attack from 192.0.2.0/24", Timestamp: time.Now()}
				findings := []alert.Finding{finding}
				if route == "http_asn_crawl" {
					findings[0].CIDRs = []string{"192.0.2.0/24", "198.51.100.0/24"}
				}
				if route == "netblock" {
					cfg.AutoResponse.NetBlock = true
					cfg.AutoResponse.NetBlockThreshold = 3
					findings = nil
					saveBlockState(cfg.StatePath, &blockState{IPs: []blockedIP{{IP: "192.0.2.91"}, {IP: "192.0.2.92"}, {IP: "192.0.2.93"}}})
				}
				actions := AutoBlockIPs(cfg, findings)
				if len(actions) != tc.want {
					t.Fatalf("applied subnet findings=%+v, want %d", actions, tc.want)
				}
				if route == "http_asn_crawl" {
					if state := loadBlockState(cfg.StatePath); state.BlocksThisHour != tc.want {
						t.Fatalf("accepted ASN budget=%d, want %d", state.BlocksThisHour, tc.want)
					}
					if tc.want > 0 && len(b.requests) != 1 {
						t.Fatalf("audit error bypassed the hourly cap: attempts=%d", len(b.requests))
					}
				}
			})
		}
	}
}

type promotionAuditBlocker struct {
	recordingRequestBlocker
	promotionErr     error
	promotionOutcome firewall.BlockOutcome
}

func (b *promotionAuditBlocker) LengthenBlockWithFindingID(_, _, _ string, timeout time.Duration) (firewall.BlockOutcome, error) {
	if timeout != admission.LongLifetime {
		return firewall.BlockOutcomeNoop, fmt.Errorf("lengthened to %v, want %v", timeout, admission.LongLifetime)
	}
	return b.promotionOutcome, b.promotionErr
}

func TestAutoPromotionAuditPendingRetainsAppliedFinding(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome firewall.BlockOutcome
		err     error
		want    bool
	}{
		{name: "verified", outcome: firewall.BlockOutcomeLive, err: firewall.ErrActionAuditPending, want: true},
		{name: "unknown", outcome: firewall.BlockOutcomeNoop, err: firewall.ErrActionUnknown},
		{name: "unchanged", outcome: firewall.BlockOutcomeNoop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			cfg.AutoResponse.PermBlock = true
			cfg.AutoResponse.PermBlockCount = 2
			b := &promotionAuditBlocker{promotionErr: tc.err, promotionOutcome: tc.outcome}
			applyBlockTestSetup(t, b)
			req := ApplyBlockRequest{IP: "192.0.2.94", FindingID: "promotion-cause", Source: BlockSourceIncident, TTL: time.Hour}
			if _, err := ApplyBlock(cfg, req); err != nil {
				t.Fatal(err)
			}
			result, err := ApplyBlock(cfg, req)
			if err != nil {
				t.Fatal(err)
			}
			promoted := false
			for _, finding := range result.Findings {
				promoted = promoted || strings.Contains(finding.Message, "AUTO-PERMBLOCK")
			}
			if promoted != tc.want {
				t.Fatalf("promotion finding=%t, want %t: %+v", promoted, tc.want, result.Findings)
			}
			tracker := loadPermBlockTracker(cfg.StatePath)
			_, renewable := tracker.LongEnds[req.IP]
			if len(tracker.IPs[req.IP]) != 2 || renewable != tc.want {
				t.Fatalf("incorrect escalation history: %+v", tracker)
			}
		})
	}
}
