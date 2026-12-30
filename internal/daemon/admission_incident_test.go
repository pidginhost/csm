package daemon

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/state"
)

// withIncidentsReady is the incident tracking a started daemon has.
func withIncidentsReady(t *testing.T) {
	t.Helper()
	previous := incidentsReady.Swap(incident.NewCorrelator(incident.CorrelatorConfig{}))
	t.Cleanup(func() { incidentsReady.Store(previous) })
}

// Admission starts before the incident correlator. Its applied blocks wait in
// the outbox, and delivering one never builds the correlator early: that
// would leave it without a firewall for good.
func TestAppliedBlocksWaitForTheIncidentCorrelator(t *testing.T) {
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	opts := New(&config.Config{StatePath: t.TempDir()}, nil, nil, "").admissionOptions(nil)
	row := appliedRow(t, "8", "203.0.113.48", time.Now().Add(time.Hour))
	if err := opts.Applied([]admission.AuditRow{row}); !errors.Is(err, errIncidentsStarting) {
		t.Fatalf("delivery before the correlator exists = %v", err)
	}
	if incidentCorrelator != nil {
		t.Fatal("a delivery built the incident correlator")
	}
	c := IncidentCorrelator()
	if incidentsReady.Load() != c {
		t.Fatal("the built correlator receives no applied blocks")
	}
}

// incidentEngine applies every block, or refuses each one because the
// firewall already holds the address.
type incidentEngine struct {
	refuse  bool
	mu      sync.Mutex
	asked   int
	applied []firewall.BlockMember
	onCheck func()
	onApply func()
}

func (e *incidentEngine) refusal() (firewall.BlockRefusal, firewall.ExistingBlock) {
	if !e.refuse {
		return "", firewall.ExistingBlock{}
	}
	return firewall.BlockRefusedExisting, firewall.ExistingBlock{ID: "eff_00112233445566778899aabbccddeeff", ExpiresAt: time.Now().Add(time.Hour)}
}

func (e *incidentEngine) CheckBlockBatchEffects(m []firewall.BlockMember) ([]firewall.BlockCheck, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.onCheck != nil && len(m) > 0 {
		e.onCheck()
		e.onCheck = nil
	}
	e.asked += len(m)
	out := make([]firewall.BlockCheck, len(m))
	for i := range m {
		out[i].Refusal, out[i].Existing = e.refusal()
	}
	return out, nil
}

func (e *incidentEngine) BlockAdmissionSnapshot(m []firewall.BlockMember, _ []string) (firewall.BlockAdmission, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.asked += len(m)
	out := firewall.BlockAdmission{Answers: make([]firewall.BlockAnswer, len(m))}
	for i := range m {
		out.Answers[i] = firewall.BlockAnswer{Action: m[i].Action, IP: m[i].IP, Net: m[i].Net}
		out.Answers[i].Refusal, out.Answers[i].Existing = e.refusal()
	}
	return out, nil
}

func (e *incidentEngine) ApplyBlockBatch(m []firewall.BlockMember) ([]firewall.BlockResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.onApply != nil && len(m) > 0 {
		e.onApply()
		e.onApply = nil
	}
	e.applied = append(e.applied, m...)
	out := make([]firewall.BlockResult, len(m))
	for i := range out {
		out[i].Effect = firewall.BlockApplied
	}
	return out, nil
}

func (e *incidentEngine) RetireBlockActions(a []firewall.BlockAction) ([]bool, error) {
	return make([]bool, len(a)), nil
}

func (e *incidentEngine) HeldBlockActions(a []firewall.BlockAction) ([]bool, error) {
	out := make([]bool, len(a))
	for i := range out {
		out[i] = true
	}
	return out, nil
}

func (e *incidentEngine) LiftBlockActions(a []firewall.BlockAction, _ string) ([]bool, error) {
	return make([]bool, len(a)), nil
}
func (e *incidentEngine) LeaseNow() time.Time                              { return time.Now() }
func (e *incidentEngine) MarkBlockActionsUnverified([]string) (int, error) { return 0, nil }
func (e *incidentEngine) ProbeBlockState() error                           { return nil }

// startIncidentOwner runs the real owner over engine with the incident
// correlator wired to it, as a started daemon has them.
func startIncidentOwner(t *testing.T, engine *incidentEngine, expiry string) (*Daemon, *incident.Correlator) {
	t.Helper()
	dir := t.TempDir()
	db, restore := openTestBoltStore(t, dir)
	t.Cleanup(restore)
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	t.Cleanup(checks.SetGlobalThreatDBForTest(dir))
	cfg := publishTestConfig(t, "auto_response:\n  enabled: true\n  block_ips: true\n  dry_run: false\n  block_expiry: "+expiry+"\nincidents:\n  auto_block:\n    enabled: true\n    block_at_severity: critical\n")
	cfg.StatePath = dir
	d := New(cfg, st, nil, "")
	d.firewallStarted.Store(true)
	opts := d.admissionOptions(db)
	started := time.Now()
	opts.Clock = func() (admission.ClockReading, error) {
		return admission.ClockReading{Wall: time.Now(), BootID: "0f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b", SinceBoot: time.Hour + time.Since(started)}, nil
	}
	opts.Inventory = func() (admission.InventoryObservation, error) {
		return admission.InventoryObservation{Accounts: []string{"alice"}, Incarnations: map[string]string{"alice": "startdate:1"}}, nil
	}
	opts.WriteAudit = func([]actionlog.Record) error { return nil }
	opts.Blocks = func() admissionowner.BlockEngine { return engine }
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	d.startAdmissionWith(opts)
	t.Cleanup(d.stopAdmission)
	SetIncidentConfigSource(func() *config.Config { return cfg })
	SetIncidentSprayBlocker(d.applyIncidentBlock)
	return d, IncidentCorrelator()
}

// Through the real owner, an incident's ladder moves when its block applies
// and stays put when admission accepts the block and then refuses it.
func TestIncidentLadderFollowsTheAdmissionOutcome(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "applied", true: "refused"}[refuse], func(t *testing.T) {
			engine := &incidentEngine{refuse: refuse}
			d, c := startIncidentOwner(t, engine, "24h")

			at := time.Now().UTC()
			id, _, err := c.OnFinding(alert.Finding{
				Check: "modsec_csm_block_escalation", Severity: alert.Critical, SourceIP: "203.0.113.82", Timestamp: at,
				Observation: alert.Observation{Producer: string(checkpolicy.ProducerModSecLog), Stream: "modsec", Cursor: "offset=1", ObservedAt: at},
				Attribution: admission.AttributionHTTPPeer,
			})
			if err != nil {
				t.Fatal(err)
			}
			if inc, _ := c.Get(id); inc.BlockRequest.IP != "203.0.113.82" && inc.AutoBlock.Count == 0 {
				t.Fatalf("no block was left to admission: %+v, owner %+v", inc, d.AdmissionStatus().Owner)
			}
			settled := func() bool {
				inc, _ := c.Get(id)
				if !refuse {
					return inc.AutoBlock.Count == 1
				}
				engine.mu.Lock()
				defer engine.mu.Unlock()
				return engine.asked > 0
			}
			for deadline := time.Now().Add(20 * time.Second); !settled(); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					inc, _ := c.Get(id)
					t.Fatalf("admission never settled the block: %+v %+v, status %+v", inc.AutoBlock, inc.BlockRequest, d.AdmissionStatus().Owner)
				}
			}
			// Stopping ends the turn in progress and its deliveries.
			d.stopAdmission()
			inc, _ := c.Get(id)
			engine.mu.Lock()
			defer engine.mu.Unlock()
			if refuse {
				if inc.AutoBlock != (incident.AutoBlockState{}) || inc.BlockRequest.IP == "" || len(engine.applied) != 0 {
					t.Fatalf("refused block moved the ladder: %+v, request %+v, applied %+v", inc.AutoBlock, inc.BlockRequest, engine.applied)
				}
				return
			}
			if len(engine.applied) != 1 || inc.AutoBlock.Count != 1 || !inc.AutoBlock.ExpiresAt.Equal(engine.applied[0].ExpiresAt) || inc.BlockRequest != (incident.BlockRequest{}) {
				t.Fatalf("ladder %+v, request %+v, want the applied block %+v", inc.AutoBlock, inc.BlockRequest, engine.applied)
			}
		})
	}
}

// setRefuse switches the engine between refusing and applying.
func (e *incidentEngine) setRefuse(refuse bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.refuse = refuse
}

// A week-long block that admission accepts and then refuses is asked for
// again at the same length, and the same owner applies the retry. A longer
// step follows only a block that applied.
func TestRefusedWeekBlockIsRetriedAtTheSameStep(t *testing.T) {
	const week, ip = 7 * 24 * time.Hour, "203.0.113.83"
	engine := &incidentEngine{refuse: true}
	d, c := startIncidentOwner(t, engine, "168h")
	find := func(cursor string) string {
		t.Helper()
		at := time.Now().UTC()
		id, _, err := c.OnFinding(alert.Finding{
			Check: "modsec_csm_block_escalation", Severity: alert.Critical, SourceIP: ip, Timestamp: at,
			Observation: alert.Observation{Producer: string(checkpolicy.ProducerModSecLog), Stream: "modsec", Cursor: cursor, ObservedAt: at},
			Attribution: admission.AttributionHTTPPeer,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: incidents %+v, owner %+v", what, c.Snapshot(), d.AdmissionStatus().Owner)
			}
		}
	}
	queued := func() int {
		q := d.AdmissionStatus().Ledger.Queue
		return int(q.Queued + q.Reserved + q.Executing + q.Retrying)
	}

	// The first block has lapsed; a new finding is due the week.
	c.Restore([]incident.Incident{{
		ID: "inc_week", Kind: incident.KindWebAttack, Status: incident.StatusOpen, Severity: alert.Critical,
		CorrelationKey: &incident.Key{RemoteIP: ip}, CreatedAt: time.Now().Add(-25 * time.Hour), UpdatedAt: time.Now(),
		AutoBlock: incident.AutoBlockState{Count: 1, LastAt: time.Now().Add(-25 * time.Hour), ExpiresAt: time.Now().Add(-time.Hour)},
	}})
	if id := find("offset=1"); id != "inc_week" {
		t.Fatalf("finding joined %s", id)
	}
	wait("admission never judged the first request", func() bool {
		engine.mu.Lock()
		defer engine.mu.Unlock()
		return engine.asked > 0
	})
	wait("the refused request stayed queued", func() bool { d.reloadAdmission(); return queued() == 0 })
	inc, _ := c.Get("inc_week")
	if inc.AutoBlock.Count != 1 || inc.BlockRequest.TTL != week {
		t.Fatalf("refused week: ladder %+v, request %+v", inc.AutoBlock, inc.BlockRequest)
	}

	// Past the hold the address attacks again, and nothing covers it now.
	engine.setRefuse(false)
	inc.BlockRequest.At = inc.BlockRequest.At.Add(-2 * time.Minute)
	c.Restore([]incident.Incident{inc})
	find("offset=2")
	wait("the retry never applied", func() bool { got, _ := c.Get("inc_week"); return got.AutoBlock.Count == 2 })
	d.stopAdmission()
	engine.mu.Lock()
	defer engine.mu.Unlock()
	inc, _ = c.Get("inc_week")
	if len(engine.applied) != 1 || !inc.AutoBlock.ExpiresAt.Equal(engine.applied[0].ExpiresAt) || inc.AutoBlock.ExpiresAt.Sub(inc.AutoBlock.LastAt) < week-time.Minute {
		t.Fatalf("ladder %+v, applied %+v", inc.AutoBlock, engine.applied)
	}
}

// Under the default day-long lease admission itself runs the week-long
// second step of an incident ladder, and the status no longer lists it as a
// preview. The 30-day step is still previewed.
func TestWeekStepRunsUnderADayLease(t *testing.T) {
	const week, ip = 7 * 24 * time.Hour, "203.0.113.84"
	engine := &incidentEngine{}
	d, c := startIncidentOwner(t, engine, "24h")
	c.Restore([]incident.Incident{{
		ID: "inc_day_lease", Kind: incident.KindWebAttack, Status: incident.StatusOpen, Severity: alert.Critical,
		CorrelationKey: &incident.Key{RemoteIP: ip}, CreatedAt: time.Now().Add(-25 * time.Hour), UpdatedAt: time.Now(),
		AutoBlock: incident.AutoBlockState{Count: 1, LastAt: time.Now().Add(-25 * time.Hour), ExpiresAt: time.Now().Add(-time.Hour)},
	}})
	at := time.Now().UTC()
	id, _, err := c.OnFinding(alert.Finding{
		Check: "modsec_csm_block_escalation", Severity: alert.Critical, SourceIP: ip, Timestamp: at,
		Observation: alert.Observation{Producer: string(checkpolicy.ProducerModSecLog), Stream: "modsec", Cursor: "offset=1", ObservedAt: at},
		Attribution: admission.AttributionHTTPPeer,
	})
	if err != nil || id != "inc_day_lease" {
		t.Fatalf("finding joined %q: %v", id, err)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if inc, _ := c.Get(id); inc.AutoBlock.Count == 2 {
			break
		}
		if time.Now().After(deadline) {
			inc, _ := c.Get(id)
			t.Fatalf("the week step never applied: ladder %+v, request %+v, owner %+v", inc.AutoBlock, inc.BlockRequest, d.AdmissionStatus().Owner)
		}
	}
	flips := d.AdmissionStatus().Owner.PreviewFlips
	d.stopAdmission()
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.applied) != 1 || engine.applied[0].IP != ip {
		t.Fatalf("admission applied %+v, want one block of %s", engine.applied, ip)
	}
	if lasts := engine.applied[0].ExpiresAt.Sub(at); lasts < week-time.Minute || lasts > week+time.Minute {
		t.Fatalf("the block lasts %v, want a week", lasts)
	}
	if !slices.Equal(flips, []string{admission.FlipLong}) {
		t.Fatalf("preview flips = %v, want only the 30-day step", flips)
	}
}

// Admission must deliver the standing decision made at reservation, even
// when the login is revoked before the outbox reaches the incident.
func TestCustomerIncidentExpirySurvivesDelivery(t *testing.T) {
	const ip, account = "203.0.113.85", "alice@example.com"
	engine := &incidentEngine{}
	d, c := startIncidentOwner(t, engine, "1h")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	engine.mu.Lock()
	engine.onCheck = func() { d.knownCustomers.NoteTrusted(ip, knownCustomerSMTP, account, time.Now(), serviceLog) }
	engine.onApply = func() { d.knownCustomers.Revoke(account) }
	engine.mu.Unlock()
	at := time.Now().UTC()
	c.Restore([]incident.Incident{{
		ID: "inc_customer", Kind: incident.KindWebAttack, Status: incident.StatusOpen, Severity: alert.Critical,
		CorrelationKey: &incident.Key{RemoteIP: ip}, CreatedAt: at.Add(-2 * time.Hour), UpdatedAt: at,
		AutoBlock: incident.AutoBlockState{Count: 1, LastAt: at.Add(-2 * time.Hour), ExpiresAt: at.Add(-time.Hour)},
	}})
	id, _, err := c.OnFinding(alert.Finding{
		Check: "modsec_csm_block_escalation", Severity: alert.Critical, SourceIP: ip, Timestamp: at,
		Observation: alert.Observation{Producer: string(checkpolicy.ProducerModSecLog), Stream: "modsec", Cursor: "offset=1", ObservedAt: at},
		Attribution: admission.AttributionHTTPPeer,
	})
	if err != nil || id != "inc_customer" {
		t.Fatalf("finding joined %q: %v", id, err)
	}
	wantCustomerIncidentBlock(t, d, c, engine, id, at, time.Hour)
	if engine.onCheck != nil || engine.onApply != nil || d.knownCustomers.hasStanding(ip) {
		t.Fatal("expected a login during the check and revocation before delivery")
	}
}

func wantCustomerIncidentBlock(t *testing.T, d *Daemon, c *incident.Correlator, engine *incidentEngine, id string, at time.Time, ttl time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		inc, _ := c.Get(id)
		if inc.AutoBlock.Count == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("customer block did not settle: ladder %+v, request %+v", inc.AutoBlock, inc.BlockRequest)
		}
	}
	d.stopAdmission()
	inc, _ := c.Get(id)
	labeled := slices.ContainsFunc(inc.Actions, func(a incident.IncidentAction) bool {
		return strings.HasSuffix(a.Details, "("+ttl.String()+")")
	})
	if !labeled || inc.BlockRequest != (incident.BlockRequest{}) || len(engine.applied) != 1 ||
		!inc.AutoBlock.ExpiresAt.Equal(engine.applied[0].ExpiresAt) || inc.AutoBlock.ExpiresAt.Before(at.Add(ttl)) ||
		inc.AutoBlock.ExpiresAt.After(at.Add(ttl+time.Minute)) {
		t.Fatalf("ladder %+v, actions %+v, applied %+v, want one %v block", inc.AutoBlock, inc.Actions, engine.applied, ttl)
	}
}

func TestCustomerIncidentFollowsReloadedExpiry(t *testing.T) {
	const ip = "203.0.113.86"
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	checks.SetCustomerStanding(func(addr string) bool { return addr == ip })
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs = true, true
	cfg.AutoResponse.BlockExpiry = "24h"
	cfg.Incidents.AutoBlock.Enabled = true
	cfg.Incidents.AutoBlock.BlockAtSeverity = "critical"
	SetIncidentConfigSource(func() *config.Config { return cfg })
	var lifetime time.Duration
	SetIncidentSprayBlocker(func(_ string, _ string, ttl time.Duration, _ string, _ incident.PreparedRoot, _ admission.Entry) (bool, error) {
		lifetime = ttl
		return true, nil
	})
	c := IncidentCorrelator()
	at := time.Now().UTC()
	c.Restore([]incident.Incident{{
		ID: "inc_reload", Kind: incident.KindWebAttack, Status: incident.StatusOpen, Severity: alert.Critical,
		CorrelationKey: &incident.Key{RemoteIP: ip}, CreatedAt: at.Add(-25 * time.Hour), UpdatedAt: at,
		AutoBlock: incident.AutoBlockState{Count: 1, LastAt: at.Add(-25 * time.Hour), ExpiresAt: at.Add(-time.Hour)},
	}})
	reloaded := *cfg
	reloaded.AutoResponse.BlockExpiry = "15m"
	cfg = &reloaded
	id, _, err := c.OnFinding(alert.Finding{
		Check: "modsec_csm_block_escalation", Severity: alert.Critical, SourceIP: ip, Timestamp: at,
	})
	if err != nil || id != "inc_reload" {
		t.Fatalf("finding joined %q: %v", id, err)
	}
	inc, _ := c.Get(id)
	if lifetime != 15*time.Minute || inc.AutoBlock.Count != 2 || inc.AutoBlock.ExpiresAt.Sub(inc.AutoBlock.LastAt) != lifetime {
		t.Fatalf("lifetime %v, ladder %+v, want one 15m block", lifetime, inc.AutoBlock)
	}
}

// Standing can change after the correlator selects the rung, before the
// synchronous hand-off reaches either admission or the legacy writer.
func TestCustomerLoginInsideIncidentHandoff(t *testing.T) {
	const ip, account = "203.0.113.87", "alice@example.com"
	for _, path := range []string{"legacy", "admission"} {
		t.Run(path, func(t *testing.T) {
			t.Cleanup(func() { checks.SetCustomerStanding(nil) })
			var d *Daemon
			var c *incident.Correlator
			var legacy *customerTestBlocker
			engine := &incidentEngine{}
			if path == "legacy" {
				resetIncidentForTest()
				t.Cleanup(resetIncidentForTest)
				var cfg *config.Config
				d, cfg, legacy, _ = customerBlockSetup(t)
				cfg.Incidents.AutoBlock.Enabled = true
				cfg.Incidents.AutoBlock.BlockAtSeverity = "critical"
				SetIncidentConfigSource(func() *config.Config { return cfg })
				SetIncidentSprayBlocker(d.applyIncidentBlock)
				c = IncidentCorrelator()
			} else {
				d, c = startIncidentOwner(t, engine, "1h")
			}
			expiry := d.currentCfg().BlockExpiryDuration()
			first := true
			checks.SetCustomerStanding(func(addr string) bool {
				if first && addr == ip {
					first = false
					d.knownCustomers.NoteTrusted(addr, knownCustomerSMTP, account, time.Now(), serviceLog)
					return false
				}
				return d.knownCustomers.hasStanding(addr)
			})
			at := time.Now().UTC()
			c.Restore([]incident.Incident{{
				ID: "inc_login", Kind: incident.KindWebAttack, Status: incident.StatusOpen, Severity: alert.Critical,
				CorrelationKey: &incident.Key{RemoteIP: ip}, CreatedAt: at.Add(-25 * time.Hour), UpdatedAt: at,
				AutoBlock: incident.AutoBlockState{Count: 1, LastAt: at.Add(-25 * time.Hour), ExpiresAt: at.Add(-time.Hour)},
			}})
			id, _, err := c.OnFinding(alert.Finding{
				Check: "modsec_csm_block_escalation", Severity: alert.Critical, SourceIP: ip, Timestamp: at,
				Observation: alert.Observation{Producer: string(checkpolicy.ProducerModSecLog), Stream: "modsec", Cursor: "offset=1", ObservedAt: at},
				Attribution: admission.AttributionHTTPPeer,
			})
			if err != nil || id != "inc_login" || first {
				t.Fatalf("finding joined %q, standing unchanged=%t: %v", id, first, err)
			}
			inc, _ := c.Get(id)
			if path == "legacy" {
				if len(legacy.calls) != 1 || legacy.calls[0].ttl != expiry || inc.AutoBlock.Count != 2 || inc.AutoBlock.ExpiresAt.Sub(inc.AutoBlock.LastAt) != expiry {
					t.Fatalf("legacy calls %+v and ladder %+v, want %v", legacy.calls, inc.AutoBlock, expiry)
				}
				return
			}
			if inc.AutoBlock.Count != 2 && inc.BlockRequest.TTL != expiry {
				t.Fatalf("request %+v and ladder %+v, want %v", inc.BlockRequest, inc.AutoBlock, expiry)
			}
			wantCustomerIncidentBlock(t, d, c, engine, id, at, expiry)
		})
	}
}
