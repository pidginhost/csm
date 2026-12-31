package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/reporting"
)

func TestGeoIPCentralLookupOffAlertHook(t *testing.T) {
	cfg, blocker := applyWiringSetup(t)
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	defer config.SetActive(config.Active())
	config.SetActive(cfg)
	defer checks.SetHTTPRewrite(checks.CurrentHTTPRewrite())
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteNone})
	defer setGeoIPDB(getGeoIPDB())
	calls := 0
	available := false
	checks.SetASNResolver(func(string) (uint, string, bool) {
		calls++
		return 64512, "Edge", available
	})
	owner := withRecordingAdmission(t)
	d := New(cfg, nil, nil, "")
	f := observedBruteForce("203.0.113.91")
	store := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: f.SourceIP, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	a, ok := d.planCentralAction(store, reporting.ActionBlockIfLocalCorroborated, 80, func(string) bool { return false }, f)
	if !ok || calls != 0 {
		t.Errorf("planned %v with %d lookups on the alert hook", ok, calls)
	}
	if err := d.performCentralAction(a); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(owner.refusals) != 1 || len(owner.got()) != 0 || len(blocker.calls) != 0 {
		t.Errorf("calls %d, refusals %v, responses %v, blocks %v", calls, owner.refusals, owner.got(), blocker.calls)
	}
	available = true
	a, ok = d.planCentralAction(store, reporting.ActionBlockIfLocalCorroborated, 80, func(string) bool { return false }, f)
	if !ok || calls != 1 {
		t.Errorf("before reload: planned %v with %d calls", ok, calls)
	}
	reloaded := *cfg
	reloaded.Thresholds.HTTPASNCrawlReverseProxyASNs = nil
	config.SetActive(&reloaded)
	if err := d.performCentralAction(a); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(owner.refusals) != 2 || len(owner.got()) != 0 || len(blocker.calls) != 0 {
		t.Errorf("lost queued proxy protection: calls %d, refusals %v, responses %v, blocks %v", calls, owner.refusals, owner.got(), blocker.calls)
	}
}

func TestGeoIPUnknownEdgeDoesNotSettleIncident(t *testing.T) {
	cfg, blocker := applyWiringSetup(t)
	cfg.Incidents.AutoBlock.Enabled, cfg.Incidents.AutoBlock.BlockAtSeverity = true, "high"
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	defer config.SetActive(config.Active())
	config.SetActive(cfg)
	defer checks.SetHTTPRewrite(checks.CurrentHTTPRewrite())
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteNone})
	defer setGeoIPDB(getGeoIPDB())
	available := false
	checks.SetASNResolver(func(string) (uint, string, bool) { return 64513, "Direct", available })
	owner := withRecordingAdmission(t)
	owner.executes = true
	d := New(cfg, nil, nil, "")
	f := observedBruteForce("203.0.113.91")
	root := prepareIncidentRoot(f)
	if root.Err != nil || root.Check() != f.Check {
		t.Errorf("interruption kept as a permanent verdict: %v", root.Err)
	}
	apply := func() (bool, error) {
		return d.applyIncidentBlock(f.SourceIP, "incident", 7*24*time.Hour, "test", root, admission.EntryIncident)
	}
	if settled, err := apply(); settled || err != nil || len(blocker.calls) != 0 || len(owner.got()) != 0 {
		t.Errorf("outage settled %v, err %v, blocks %v, responses %v", settled, err, blocker.calls, owner.got())
	}
	available = true
	if settled, err := apply(); !settled || err != nil || len(blocker.calls) != 1 {
		t.Errorf("recovery settled %v, err %v, blocks %v", settled, err, blocker.calls)
	}
}
