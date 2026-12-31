package checks

import (
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
)

func TestGeoIPScanResolvesOutsideBlockLock(t *testing.T) {
	withKnownProxyPrefixes(t)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteNone})
	withChallengeList(t, nil)
	defer config.SetActive(config.Active())
	for _, mode := range []string{"live", "preview", "absent"} {
		t.Run(mode, func(t *testing.T) {
			cfg := liveAutoBlockConfig(t)
			cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
			config.SetActive(cfg)
			a, _ := withCrawlAdmission(t)
			a.executes = mode == "live"
			if mode == "absent" {
				SetResponseAdmission(nil)
			}
			b := withBlocker(t)
			const ip = "203.0.113.91"
			calls := map[string]int{}
			SetASNResolver(func(ip string) (uint, string, bool) {
				calls[ip]++
				if blockStateMu.TryLock() {
					blockStateMu.Unlock()
				} else {
					t.Errorf("looked up %s while holding the automatic block lock", ip)
				}
				return 0, "", false
			})
			AutoBlockIPs(cfg, []alert.Finding{
				httpPeerFinding(ip),
				crawlFinding([]string{"203.0.113.0/24"}, ip, "203.0.113.92"),
			})
			if len(b.calls) != 0 || len(b.blockedSubnet) != 0 || len(a.responses()) != 0 {
				t.Errorf("possible edge was blocked: IPs %v, ranges %v, submissions %v", b.calls, b.blockedSubnet, a.responses())
			}
			if calls[ip] != 1 || calls["203.0.113.92"] != 1 {
				t.Errorf("worker lookups = %v, want one per address", calls)
			}
		})
	}
}

func TestGeoIPDerivedBlocksDuringOutage(t *testing.T) {
	withKnownProxyPrefixes(t)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteNone})
	cfg := liveAutoBlockConfig(t)
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	calls := 0
	SetASNResolver(func(string) (uint, string, bool) {
		calls++
		return 0, "", false
	})
	f := httpPeerFinding("203.0.113.91")
	req := ApplyBlockRequest{IP: f.SourceIP, TTL: time.Hour, Entry: admission.EntryIncident, RootFinding: f}
	a := withAdmission(t)
	for _, owner := range []ResponseAdmission{a, nil} {
		SetResponseAdmission(owner)
		if err := respondDerived(req, cfg); !errors.Is(err, ErrBlockRefusedOnEvidence) {
			t.Errorf("derived legacy block of unresolved relay allowed: %v", err)
		}
	}
	before := calls
	req.RootFinding.Check = "ssh_login_unknown_ip"
	req.RootFinding.Attribution = admission.AttributionPeer
	req.RootFinding.Observation.Producer = string(checkpolicy.ProducerSSHJournal)
	if err := req.finalRefusal(cfg); err != nil || calls != before {
		t.Errorf("SSH decision used the network reader: calls %d, err %v", calls-before, err)
	}
}

func TestGeoIPFallbackChecksTheActualWebTarget(t *testing.T) {
	withKnownProxyPrefixes(t)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteNone})
	withChallengeList(t, nil)
	defer config.SetActive(config.Active())
	const ip = "203.0.113.91"
	for _, mode := range []string{"port", "lost observation", "reload"} {
		t.Run(mode, func(t *testing.T) {
			cfg := liveAutoBlockConfig(t)
			live := *cfg
			live.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
			config.SetActive(&live)
			f := httpPeerFinding(ip)
			switch mode {
			case "port":
				f.SourceIP += ":443"
			case "lost observation":
				f.Observation, f.Attribution = alert.Observation{}, admission.AttributionUnknown
			}
			if mode != "reload" {
				cfg = &live
			}
			a, _ := withCrawlAdmission(t)
			a.executes = false
			b := withBlocker(t)
			SetASNResolver(func(string) (uint, string, bool) { return 0, "", false })
			AutoBlockIPs(cfg, []alert.Finding{f})
			if len(b.calls) != 0 {
				t.Errorf("blocked an unresolved edge: %v", b.calls)
			}
			SetASNResolver(func(string) (uint, string, bool) { return 64513, "Direct", true })
			AutoBlockIPs(cfg, []alert.Finding{f})
			if len(b.calls) != 1 || b.calls[0].ip != ip {
				t.Errorf("lost the ordinary fallback after recovery: %v", b.calls)
			}
		})
	}
}

func TestGeoIPRechecksAnAddressWithMissingEvidence(t *testing.T) {
	withKnownProxyPrefixes(t)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteNone})
	withChallengeList(t, nil)
	defer config.SetActive(config.Active())
	cfg := liveAutoBlockConfig(t)
	cfg.AutoResponse.BlockCpanelLogins = true
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	config.SetActive(cfg)
	withAdmission(t)
	SetResponseAdmission(nil)
	b := withBlocker(t)
	SetASNResolver(func(string) (uint, string, bool) { return 0, "", false })
	for _, check := range []string{"wp_login_bruteforce", "webmail_bruteforce", "ip_reputation"} {
		f := alert.Finding{Check: check, SourceIP: "203.0.113.91", Severity: alert.High, Timestamp: time.Now()}
		if !BlockableFinding(cfg, f) {
			t.Fatalf("%s would not exercise the block path", check)
		}
		AutoBlockIPs(cfg, []alert.Finding{f})
		if len(b.calls) != 0 {
			t.Errorf("%s replay blocked a possible edge: %v", check, b.calls)
		}
		req := ApplyBlockRequest{Entry: admission.EntryChallengeTimeout, IP: f.SourceIP, Check: check, TTL: time.Hour}
		if err := respondDerived(req, cfg); !errors.Is(err, ErrBlockNetworkUnavailable) {
			t.Errorf("%s timeout allowed a possible edge: %v", check, err)
		}
		if _, err := WebAddressFor(f).Verify(new(WebPeerReads)); admission.CauseOf(err) != admission.CauseProxyPeer {
			t.Errorf("%s accepted a possible edge for reporting: %v", check, err)
		}
	}
}
