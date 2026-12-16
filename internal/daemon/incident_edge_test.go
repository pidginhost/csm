package daemon

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/incident"
)

// Escalation can be triggered by a finding other than the one that supplied
// the address. After a restore the restored attestation requests nothing; a
// fresh one with the same shape gets the protection the case pins.
func TestIncidentLongBlockAfterRestore(t *testing.T) {
	for _, tc := range []struct {
		name         string
		kind         admission.Attribution
		cause        admission.Cause
		trim         bool
		legacyRecord bool
		protected    bool
		newEdge      bool
		block        bool
		// restoredOnly cases pin a restored record; a fresh finding
		// cannot carry it, so they stop once restored state requests nothing.
		restoredOnly bool
	}{
		{name: "proxied visitor", kind: admission.AttributionTrustedHTTPChain, cause: admission.CauseUnreachable},
		{name: "trimmed proxied visitor", kind: admission.AttributionTrustedHTTPChain, trim: true, cause: admission.CauseUnreachable},
		{name: "address also protected as a proxy", kind: admission.AttributionTrustedHTTPChain, cause: admission.CauseUnreachable, protected: true},
		{name: "old record without a verdict", legacyRecord: true, restoredOnly: true},
		{name: "direct peer", kind: admission.AttributionHTTPPeer, block: true},
		{name: "peer newly identified as an edge", kind: admission.AttributionHTTPPeer, newEdge: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, blocker := applyWiringSetup(t)
			cfg.Incidents.AutoBlock.Enabled, cfg.Incidents.AutoBlock.BlockAtSeverity = true, "critical"
			a := withRecordingAdmission(t)
			a.executes = true
			d := New(cfg, nil, nil, "")
			f := observedBruteForce("203.0.113.99")
			f.Attribution = tc.kind
			settings := incident.CorrelatorConfig{
				OpenThreshold:   1,
				AddressEvidence: func(check string, _ alert.Severity) bool { return check == f.Check },
				Root:            prepareIncidentRoot,
			}
			if tc.legacyRecord {
				settings.Root = nil
			}
			c := incident.NewCorrelator(settings)
			other := alert.Finding{Check: "email_php_relay_abuse", SourceIP: f.SourceIP, Severity: alert.Critical, Timestamp: f.Timestamp}
			merge := func(finding alert.Finding) string {
				t.Helper()
				id, _, err := c.OnFinding(finding)
				if err != nil || id == "" {
					t.Fatalf("merge %s: id %q, err %v", finding.Check, id, err)
				}
				return id
			}
			if tc.trim {
				for range 260 {
					merge(other)
				}
			}
			id := merge(f)
			if tc.trim {
				for range 600 {
					merge(other)
				}
			}
			inc, ok := c.Get(id)
			if !ok || inc.RemoteIPEvidenceFinding != alert.FindingID(f) {
				t.Fatal("missing attesting finding")
			}
			if tc.trim {
				for _, ev := range inc.Timeline {
					if ev.Check == f.Check {
						t.Fatal("fixture retained attesting event")
					}
				}
			}
			inc.AutoBlock = incident.AutoBlockState{Count: 2, ExpiresAt: time.Now().Add(-time.Hour)}
			raw, err := json.Marshal(inc)
			if err != nil {
				t.Fatal(err)
			}
			var stored incident.Incident
			if err := json.Unmarshal(raw, &stored); err != nil {
				t.Fatal(err)
			}
			if tc.newEdge {
				previous := checks.CurrentASNLookup()
				t.Cleanup(func() { checks.SetASNLookup(previous) })
				checks.SetASNLookup(func(string) (uint, string) { return 64512, "" })
				cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
			}
			if tc.protected {
				cfg.WebServer.TrustedProxies = []string{f.SourceIP}
			}
			settings.Root = prepareIncidentRoot
			settings.AutoBlock = incident.IncidentAutoBlockConfig{Enabled: true, BlockAtSeverity: "critical"}
			requests := 0
			fresh := f
			fresh.Timestamp = time.Now()
			fresh.Observation.ObservedAt = fresh.Timestamp
			fresh.Observation.Cursor = "offset=10"
			settings.OnIncidentBlock = func(ip, reason string, ttl time.Duration, fid string, root incident.PreparedRoot) incident.BlockAnswer {
				requests++
				if got := admission.CauseOf(root.Err); got != tc.cause {
					t.Fatalf("fresh refusal = %s, want %s", got, tc.cause)
				}
				if ttl != admission.LongLifetime || fid != alert.FindingID(fresh) {
					t.Fatalf("request ttl=%v finding=%s", ttl, fid)
				}
				taken, err := d.applyIncidentBlock(ip, reason, ttl, fid, root, admission.EntryIncident)
				if err != nil {
					t.Fatal(err)
				}
				if !taken {
					return incident.BlockDeclined
				}
				return incident.BlockLive
			}
			c = incident.NewCorrelator(settings)
			c.Restore([]incident.Incident{stored})
			// The restored attestation alone requests nothing and the
			// ladder stays where it was.
			merge(other)
			merge(other)
			got, _ := c.Get(id)
			if requests != 0 || got.AutoBlock.Count != 2 || len(blocker.calls) != 0 || len(a.refusals) != 0 || len(a.got()) != 0 {
				t.Fatalf("restored state requested: requests=%d state=%+v calls=%+v refusals=%+v", requests, got.AutoBlock, blocker.calls, a.refusals)
			}
			if tc.restoredOnly {
				return
			}
			merge(fresh)
			merge(other)
			got, _ = c.Get(id)
			actions := 0
			for _, action := range got.Actions {
				if action.Action == "incident_block_requested" {
					actions++
				}
			}
			if requests != 1 || actions != 1 || got.AutoBlock.Count != 3 || got.AutoBlock.LastAt.IsZero() || !got.AutoBlock.ExpiresAt.Equal(got.AutoBlock.LastAt.Add(admission.LongLifetime)) || got.Status != incident.StatusOpen {
				t.Fatalf("requests=%d actions=%d state=%+v status=%s", requests, actions, got.AutoBlock, got.Status)
			}
			if tc.block {
				if len(blocker.calls) != 1 || blocker.calls[0].timeout != admission.LongLifetime {
					t.Fatalf("30-day block calls: %+v", blocker.calls)
				}
			} else if len(blocker.calls) != 0 || len(a.refusals) != 1 || a.refusals[0].check != f.Check || len(a.got()) != 0 {
				t.Fatalf("legacy calls=%+v refusals=%+v submissions=%d", blocker.calls, a.refusals, len(a.got()))
			}
		})
	}
}
