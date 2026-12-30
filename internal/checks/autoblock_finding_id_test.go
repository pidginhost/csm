package checks

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

type findingIDBlocker struct {
	outcomeStubBlocker
	ids          []string
	subnetIDs    []string
	permanentIDs []string
	live         map[string]bool
}

// The session notice of a database response names the database finding
// that caused it; its addresses are never blocked.
func TestDatabaseSessionNoticeNamesTheDatabaseFinding(t *testing.T) {
	for _, check := range []string{"db_options_injection", "db_siteurl_hijack"} {
		t.Run(check, func(t *testing.T) {
			withDatabaseCoverageInstalls(t, map[string]string{
				"/home/example-account/public_html/wp-config.php": databaseCoverageConfig("site"),
			}, nil)
			mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
				switch {
				case strings.Contains(query, "SELECT option_value"):
					return []string{`<script src="http://192.0.2.1/payload.js"></script>`}, nil
				case strings.Contains(query, "SELECT meta_value FROM wp_usermeta"):
					return []string{`a:1:{s:2:"ip";s:10:"192.0.2.10";}`}, nil
				}
				return nil, nil
			})
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			cfg := pendingTestConfig(t)
			cfg.AutoResponse.CleanDatabase = true
			cfg.AutoResponse.DryRun = new(false)
			b := &findingIDBlocker{outcomeStubBlocker: outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}}
			applyBlockTestSetup(t, b)
			f := alert.Finding{Check: check, Severity: alert.High, Timestamp: time.Unix(123, 0), Message: "database compromise", Details: "Database: site\nOption: injected_option"}
			if check == "db_siteurl_hijack" {
				f.Details = "Database: site\nsiteurl = " + sharedDatabaseScript
			}
			actions := AutoRespondDBMalware(cfg, []alert.Finding{f})
			if len(b.ids) != 0 {
				t.Fatalf("session addresses were blocked: %q", b.ids)
			}
			var named bool
			for _, a := range actions {
				named = named || a.Cause != nil && a.Cause.FindingID == alert.FindingID(f) && strings.Contains(a.Details, "192.0.2.10")
			}
			if !named {
				t.Fatalf("actions = %+v, want the session notice naming the database finding", actions)
			}
		})
	}
}

func (b *findingIDBlocker) BlockIPOutcomeWithFindingID(ip, reason string, ttl time.Duration, id string) (firewall.BlockOutcome, error) {
	b.ids = append(b.ids, id)
	outcome, err := b.BlockIPOutcome(ip, reason, ttl)
	if err == nil && outcome == firewall.BlockOutcomeLive && b.live != nil {
		b.live[ip] = true
	}
	return outcome, err
}

func (b *findingIDBlocker) BlockSubnet(string, string, time.Duration) error {
	b.subnetIDs = append(b.subnetIDs, "")
	return nil
}
func (b *findingIDBlocker) BlockSubnetRequest(req firewall.ActionRequest, _ *firewall.ScanAdmission) error {
	b.subnetIDs = append(b.subnetIDs, req.FindingID)
	return nil
}
func (b *findingIDBlocker) LengthenBlockWithFindingID(_, _ string, id string, timeout time.Duration) (firewall.BlockOutcome, error) {
	if timeout != admission.LongLifetime {
		return firewall.BlockOutcomeNoop, fmt.Errorf("lengthened to %v, want %v", timeout, admission.LongLifetime)
	}
	b.permanentIDs = append(b.permanentIDs, id)
	return firewall.BlockOutcomeLive, nil
}

func TestAutoBlockRetainsOriginalFindingIDAcrossRetry(t *testing.T) {
	cfg := pendingTestConfig(t)
	b := &findingIDBlocker{outcomeStubBlocker: outcomeStubBlocker{err: errors.New("engine unavailable")}}
	applyBlockTestSetup(t, b)
	f := alert.Finding{Check: "wp_login_bruteforce", Severity: alert.High, SourceIP: "192.0.2.10", Timestamp: time.Unix(123, 0), Message: "192.0.2.10 " + strings.Repeat("evidence ", 30)}
	want := alert.NewAuditEvent("host.example.com", f).FindingID
	AutoBlockIPs(cfg, []alert.Finding{f})
	if len(b.ids) != 1 || b.ids[0] != want {
		t.Fatalf("initial attempt IDs = %q, want %s", b.ids, want)
	}
	if len(loadBlockState(cfg.StatePath).Pending) != 1 {
		t.Fatal("failed attempt was not persisted for retry")
	}
	b.err = nil
	b.outcome = firewall.BlockOutcomeLive
	AutoBlockIPs(cfg, nil)
	if len(b.ids) != 2 || b.ids[1] != want {
		t.Fatalf("retry lost original finding ID: %v", b.ids)
	}
}

func TestAutoSubnetBlocksRetainFindingID(t *testing.T) {
	for _, check := range []string{"smtp_subnet_spray", "mail_subnet_spray", "http_asn_crawl"} {
		t.Run(check, func(t *testing.T) {
			cfg := pendingTestConfig(t)
			b := &findingIDBlocker{}
			applyBlockTestSetup(t, b)
			f := alert.Finding{Check: check, Severity: alert.Critical, Timestamp: time.Unix(123, 0), Message: "Subnet evidence from 192.0.2.0/24: activity", CIDRs: []string{"192.0.2.0/24"}}
			AutoBlockIPs(cfg, []alert.Finding{f})
			want := alert.NewAuditEvent("host.example.com", f).FindingID
			if len(b.subnetIDs) != 1 || b.subnetIDs[0] != want {
				t.Fatalf("subnet action IDs = %q, want %s", b.subnetIDs, want)
			}
		})
	}
}

func TestPermanentPromotionRetainsLatestFindingID(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.PermBlock = true
	cfg.AutoResponse.PermBlockCount = config.MinBlockEscalationCount
	b := &findingIDBlocker{outcomeStubBlocker: outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}}
	applyBlockTestSetup(t, b)
	f := alert.Finding{Check: "wp_login_bruteforce", Severity: alert.High, SourceIP: "192.0.2.10", Message: "repeated login abuse"}
	for i := range config.MinBlockEscalationCount {
		f.Timestamp = time.Unix(int64(123+i), 0)
		AutoBlockIPs(cfg, []alert.Finding{f})
	}
	if len(b.permanentIDs) != 1 || b.permanentIDs[0] != alert.FindingID(f) {
		t.Fatalf("promotion IDs = %q, want final source finding", b.permanentIDs)
	}
}

func (b *findingIDBlocker) IsBlocked(ip string) bool { return b.live[ip] }

func TestNetblockRetainsLatestContributingFindingID(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.NetBlock = true
	cfg.AutoResponse.NetBlockThreshold = config.MinBlockEscalationCount
	b := &findingIDBlocker{outcomeStubBlocker: outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}, live: make(map[string]bool)}
	applyBlockTestSetup(t, b)
	seed := &blockState{}
	for i := 1; i < config.MinBlockEscalationCount; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		seed.IPs = append(seed.IPs, blockedIP{IP: ip, BlockedAt: time.Unix(1, 0)})
		b.live[ip] = true
	}
	saveBlockState(cfg.StatePath, seed)
	f := alert.Finding{Check: "wp_login_bruteforce", Severity: alert.High, SourceIP: "192.0.2.100", Timestamp: time.Unix(123, 0), Message: "new contributing observation"}
	AutoBlockIPs(cfg, []alert.Finding{f})
	want := alert.FindingID(f)
	if len(b.subnetIDs) != 1 || b.subnetIDs[0] != want {
		t.Fatalf("netblock IDs = %q, want latest contributing finding %s", b.subnetIDs, want)
	}
	// A later reconciliation with only persisted evidence retains the same link.
	AutoBlockIPs(cfg, nil)
	if len(b.subnetIDs) != 2 || b.subnetIDs[1] != want {
		t.Fatalf("persisted netblock evidence lost its cause: %q", b.subnetIDs)
	}
}
