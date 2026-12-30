package checks

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/threatintel"
)

func scanReputationEvidence(t *testing.T, cfg *config.Config, ip string) admission.Evidence {
	t.Helper()
	f := reputationFindingFor(t, CheckIPReputation(context.Background(), cfg, nil), ip)
	e, _, err := mintScanFinding(t, f)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestReputationReplayAfterFeedChange(t *testing.T) {
	const ip = "203.0.113.63"
	at := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	for _, backend := range []string{"database", "flat file"} {
		t.Run(backend, func(t *testing.T) {
			if backend == "database" {
				setupPluginStore(t)
			}
			cfg := listIPs(t, ip)
			line := sightingLines(ip, at)["HTTP request"]
			paths := sightingLogs(t, map[string]string{sightingAccessLog: line + "\n"})
			db := GetThreatDB()
			until := at.Add(time.Hour)
			db.badIPExpiry[ip] = until
			first := scanReputationEvidence(t, cfg, ip)
			if intel, _ := first.Intel(); intel.Source != "threatdb:test-feed" || !intel.Expires.Equal(until) {
				t.Fatalf("first intel = %+v", intel)
			}

			db.badIPExpiry[ip] = until.Add(time.Hour)
			if next := scanReputationEvidence(t, cfg, ip); !first.SameExceptFinding(next) {
				t.Error("renewing a temporary entry changed evidence for its original sighting")
			}
			db.badIPExpiry[ip] = until.Add(-10 * time.Minute)
			shortened := reputationFindingFor(t, CheckIPReputation(context.Background(), cfg, nil), ip)
			if _, _, err := mintScanFinding(t, shortened); admission.CauseOf(err) != admission.CauseNoObservation {
				t.Errorf("shortened provider lifetime still authorized the longer original claim: %v", err)
			}
			delete(db.badIPs, ip)
			if findings := CheckIPReputation(context.Background(), cfg, nil); len(findings) != 0 {
				t.Fatalf("withdrawn intel raised findings: %+v", findings)
			}
			_, prefix, err := net.ParseCIDR("203.0.113.0/24")
			if err != nil {
				t.Fatal(err)
			}
			db.badNets = append(db.badNets, prefix)
			if next := scanReputationEvidence(t, cfg, ip); !first.SameExceptFinding(next) {
				t.Error("CIDR fallback changed evidence for the same sighting")
			}
			newLine := sightingLines(ip, at.Add(time.Minute))["HTTP request"]
			if err := os.WriteFile(paths[sightingAccessLog], []byte(line+"\n"+newLine+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			next := scanReputationEvidence(t, cfg, ip)
			if intel, _ := next.Intel(); next.ID() == first.ID() || intel.Source != "threatdb:threat-feed-cidr" || !intel.Expires.Equal(at.Add(time.Minute+cacheExpiry)) {
				t.Fatalf("new sighting kept earlier evidence: %+v", intel)
			}
		})
	}
}

func TestReputationReplayFromFreshToCached(t *testing.T) {
	cfg, db := reputationQueueFixture(t, 1)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	const ip = "198.51.100.1"
	cfg.Reputation.Upstream.Enabled = true
	cfg.Reputation.Upstream.URL = "https://intel.example.test"
	withDefaultHTTPTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"ip":%q,"score":90,"ttl_sec":20}`, ip)
	}))
	withReputationQueueTransport(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return reputationQueueResponse(r, 200, io.NopCloser(strings.NewReader(`{"data":{"abuseConfidenceScore":75}}`))), nil
	}))
	before := time.Now()
	first := scanReputationEvidence(t, cfg, ip)
	intel, _ := first.Intel()
	if intel.Source != "upstream" || intel.Expires.Before(before.Add(20*time.Second)) || intel.Expires.After(time.Now().Add(20*time.Second)) {
		t.Errorf("fresh intel %+v exceeds the upstream response lifetime", intel)
	}
	if cached, ok := db.GetReputation(ip); !ok || cached.Score != 75 {
		t.Fatal("AbuseIPDB result was not cached")
	}
	if next := scanReputationEvidence(t, cfg, ip); !next.SameExceptFinding(first) {
		t.Fatal("cached AbuseIPDB result replaced the sighting's original intel")
	}
}

func TestReputationReplayAfterCacheRefresh(t *testing.T) {
	cfg, db := reputationQueueFixture(t, 1)
	t.Cleanup(SetGlobalThreatDBForTest(t.TempDir()))
	const ip = "198.51.100.1"
	checked := time.Now().Add(-time.Hour)
	for i, when := range []time.Time{checked, time.Now()} {
		if err := db.SetReputation(ip, store.ReputationEntry{Score: 90, CheckedAt: when}); err != nil {
			t.Fatal(err)
		}
		intel, _ := scanReputationEvidence(t, cfg, ip).Intel()
		if intel.Source != "abuseipdb" || !intel.Expires.Equal(checked.Add(cacheExpiry)) {
			t.Fatalf("scan %d returned %+v, want the first cache entry's expiry", i+1, intel)
		}
	}
}

func TestReputationSightingRequiresOverlappingIntel(t *testing.T) {
	at := time.Now().Round(0)
	for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		f := []alert.Finding{{Check: "ip_reputation", SourceIP: "203.0.113.2", Intel: &admission.IntelRef{Source: "feed", Expires: at.Add(delta)}}}
		records := map[string]scanRecord{f[0].SourceIP: {stream: "s", cursor: "c", at: at}}
		stampReputationSightings(f, records, nil, nil)
		if got := !f[0].Observation.ObservedAt.IsZero(); got != (delta > 0) {
			t.Fatalf("expiry offset %s: stamped = %t", delta, got)
		}
	}
}

type tiedProvider string

func (p tiedProvider) Name() string                               { return string(p) }
func (p tiedProvider) Score(context.Context, string) (int, error) { return 80, nil }

func TestReputationTiedProviders(t *testing.T) {
	agg := threatintel.NewAggregator()
	agg.Register(tiedProvider("upstream"))
	agg.Register(tiedProvider("rspamd"))
	for range 64 {
		v := supplementalThreatScore(context.Background(), agg, "203.0.113.1")
		if v.score != 80 || v.provider != "Rspamd" {
			t.Fatalf("tied sources chose %q, score %d", v.provider, v.score)
		}
	}
}

func TestReputationConcurrentPinsAgree(t *testing.T) {
	at := time.Now().Add(-time.Minute).UTC()
	for _, backend := range []string{"database", "flat file"} {
		t.Run(backend, func(t *testing.T) {
			var db *store.DB
			if backend == "database" {
				db = setupPluginStore(t)
			}
			dir := t.TempDir()
			first := alert.Finding{
				Check: "ip_reputation", SourceIP: "203.0.113.1", Severity: alert.High,
				Observation: alert.Observation{Producer: string(checkpolicy.ProducerReputationScan), Stream: "log", Cursor: "record", ObservedAt: at},
				Attribution: admission.AttributionDerived,
			}
			results := make(chan alert.Finding, 2)
			start := make(chan struct{})
			for _, name := range []string{"feed", "abuseipdb"} {
				go func() {
					f := []alert.Finding{first}
					f[0].Intel = &admission.IntelRef{Source: name, Expires: at.Add(time.Hour)}
					<-start
					pinReputationIntel(f, db, dir, at)
					results <- f[0]
				}()
			}
			close(start)
			a, b := <-results, <-results
			if a.Observation != first.Observation || b.Observation != first.Observation || *a.Intel != *b.Intel {
				t.Fatalf("concurrent pins returned %+v and %+v", a, b)
			}
		})
	}
}

func TestReputationPinFailureKeepsAlertOnly(t *testing.T) {
	const ip = "203.0.113.1"
	cfg := listIPs(t, ip)
	line := sightingLines(ip, time.Now().Add(-time.Minute))["HTTP request"]
	sightingLogs(t, map[string]string{sightingAccessLog: line + "\n"})
	// A malformed state file cannot be treated as an empty one.
	path := filepath.Join(cfg.StatePath, "reputation_sightings.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	f := reputationFindingFor(t, CheckIPReputation(context.Background(), cfg, nil), ip)
	if _, _, err := mintScanFinding(t, f); admission.CauseOf(err) != admission.CauseNoObservation {
		t.Fatalf("could mint without reading the first claim: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
		t.Fatalf("unreadable pins were replaced: %q, %v", data, err)
	}
}
