package daemon

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

func TestWAFDispatchScore(t *testing.T) {
	resetModSecCounters()
	t.Cleanup(resetModSecCounters)
	previous := attackdb.Global()
	db := attackdb.NewForTest(nil)
	attackdb.SetGlobal(db)
	t.Cleanup(func() { attackdb.SetGlobal(previous) })
	prev := checks.CurrentHTTPRewrite()
	t.Cleanup(func() { checks.SetHTTPRewrite(prev) })
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteNone})
	cfg := &config.Config{}
	d := suppressionTestDaemon(t, cfg, nil)
	w, path, ch := observingWatcher(t, checkpolicy.ProducerModSecLog)
	w.handler, w.cfg = parseModSecLogLineDeduped, cfg
	const ip = "203.0.113.128"
	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	line := at.Format("[Mon Jan 02 15:04:05 2006] [error] ") + `[client ` + ip + `] ModSecurity: Access denied with code 403 [id "941100"]`
	appendLog(t, path, strings.Repeat(line+"\n", 3))
	w.readNewLines()
	findings := drainObservedFindings(ch)
	var escalation alert.Finding
	for _, f := range findings {
		if f.Check == "modsec_block_escalation" {
			escalation = f
		}
	}
	if escalation.Observation.Cursor == "" {
		t.Fatal("watcher did not emit a positioned escalation")
	}
	d.dispatchBatch(findings)
	d.dispatchBatch([]alert.Finding{{Check: "waf_attack_blocked", SourceIP: ip, Severity: alert.Critical}})
	if rec := db.LookupIP(ip); rec == nil || rec.EventCount != 1 || rec.ThreatScore != 2 || rec.AutoBlocked {
		t.Fatalf("want one scored escalation without a live block: %+v", rec)
	}
	d.persistPendingFindingsOnShutdown([]alert.Finding{escalation})
	d.replayPendingFindings()
	if rec := db.LookupIP(ip); rec == nil || rec.EventCount != 1 {
		t.Errorf("parked copy scored twice: %+v", rec)
	}

	// A backlog can contain distinct escalations with the same alert text.
	first, second := escalation, escalation
	first.SourceIP, second.SourceIP = "192.0.2.30", "192.0.2.30"
	first.Observation.Cursor = alert.RecordCursor(500, line)
	second.Observation.Cursor = alert.RecordCursor(900, line)
	first.LogReplayAt, second.LogReplayAt = at, at
	d.dispatchBatch([]alert.Finding{first, second})
	if rec := db.LookupIP(first.SourceIP); rec == nil || rec.EventCount != 2 {
		t.Errorf("lost a distinct escalation in alert deduplication: %+v", rec)
	}

	t.Cleanup(checks.ResetWebPeersForTest())
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteActive})
	drains := 0
	checks.SetWebPeerDrain(func(time.Duration) bool { drains++; return true })
	direct, forged := escalation, escalation
	direct.SourceIP, forged.SourceIP = "192.0.2.31", "192.0.2.32"
	direct.Message, forged.Message = "direct", "unverified"
	direct.Timestamp, forged.Timestamp = at, at
	client := netip.MustParseAddr(direct.SourceIP)
	checks.ObserveWebPeer(at, client, client, cfg)
	checks.ObserveWebPeer(at, netip.MustParseAddr("192.0.2.33"), netip.MustParseAddr(forged.SourceIP), cfg)
	d.dispatchBatch([]alert.Finding{direct, forged})
	if drains != 1 {
		t.Errorf("peer log reads = %d, want one for the batch", drains)
	}
	if db.LookupIP(forged.SourceIP) != nil || db.LookupIP(direct.SourceIP) == nil {
		t.Error("only the verified web address should score")
	}
}

// Checking a rewritten address can wait for the web server's log. The score
// only ranks addresses, so that wait must never hold up a block.
func TestWAFScoreDoesNotDelayBlocks(t *testing.T) {
	previous := attackdb.Global()
	db := attackdb.NewForTest(nil)
	attackdb.SetGlobal(db)
	t.Cleanup(func() { attackdb.SetGlobal(previous) })
	rewrite := checks.CurrentHTTPRewrite()
	t.Cleanup(func() { checks.SetHTTPRewrite(rewrite) })
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteActive})
	t.Cleanup(checks.ResetWebPeersForTest())

	cfg, blocker := applyWiringSetup(t)
	blockedAtRead := []int{}
	checks.SetWebPeerDrain(func(time.Duration) bool {
		blockedAtRead = append(blockedAtRead, len(blocker.calls))
		return true
	})
	waf := positionedWAFScoreFinding("192.0.2.41")
	client := netip.MustParseAddr(waf.SourceIP)
	checks.ObserveWebPeer(waf.Timestamp, client, client, cfg)
	smtp := smtpBruteForceFinding("192.0.2.42")
	d := suppressionTestDaemon(t, cfg, nil)
	d.persistPendingFindingsOnShutdown([]alert.Finding{waf, smtp})
	if db.TotalIPs() != 0 || len(blocker.calls) != 0 || len(blockedAtRead) != 0 {
		t.Fatal("shutdown ran the response or scoring pipeline")
	}
	d.replayPendingFindings()
	d.replayPendingFindings()
	if len(blocker.calls) != 2 || len(blockedAtRead) == 0 || blockedAtRead[0] != 2 {
		t.Fatalf("blocks = %v, log reads = %v, want both blocks before scoring", blocker.calls, blockedAtRead)
	}
	for _, ip := range []string{waf.SourceIP, smtp.SourceIP} {
		if rec := db.LookupIP(ip); rec == nil || rec.EventCount != 1 || !rec.AutoBlocked {
			t.Errorf("want one blocked record for %s after replay, got %+v", ip, rec)
		}
	}
}

func positionedWAFScoreFinding(ip string) alert.Finding {
	at := time.Now().Add(-time.Minute)
	return alert.Finding{
		Check: "modsec_block_escalation", Severity: alert.Critical, SourceIP: ip, Timestamp: at,
		Attribution: admission.AttributionHTTPPeer,
		Observation: alert.Observation{Producer: string(checkpolicy.ProducerModSecLog), Stream: alert.FileStream(1, 2), Cursor: alert.RecordCursor(1, "deny"), ObservedAt: at},
	}
}

// The admission owner can deliver its audit row before the dispatcher
// resumes. An accepted block returns no synchronous auto_block action.
type immediateBlockAdmission struct {
	*recordingAdmission
}

func (a immediateBlockAdmission) Respond(kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error {
	if kind == admission.KindBlockIP {
		attackdb.Global().MarkBlocked(target)
		checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteNone})
	}
	return a.recordingAdmission.Respond(kind, target, e, via, ttl...)
}

func TestWAFScoreAcrossAdmissionDeliveryAndReload(t *testing.T) {
	previous := attackdb.Global()
	db := attackdb.NewForTest(nil)
	attackdb.SetGlobal(db)
	t.Cleanup(func() { attackdb.SetGlobal(previous) })
	rewrite := checks.CurrentHTTPRewrite()
	t.Cleanup(func() { checks.SetHTTPRewrite(rewrite) })
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteActive})
	t.Cleanup(checks.ResetWebPeersForTest())
	cfg, blocker := applyWiringSetup(t)
	a := withRecordingAdmission(t)
	a.executes = true
	checks.SetResponseAdmission(immediateBlockAdmission{a})

	waf := positionedWAFScoreFinding("192.0.2.43")
	client := netip.MustParseAddr(waf.SourceIP)
	checks.ObserveWebPeer(waf.Timestamp, client, client, cfg)
	unverified := positionedWAFScoreFinding("192.0.2.44")
	unverified.AutoIPResponseEvaluated = true
	unverified.Message = "unverified"
	login := observedBruteForce("192.0.2.45")
	login.Timestamp, login.Observation.ObservedAt = waf.Timestamp, waf.Timestamp
	suppressionTestDaemon(t, cfg, nil).dispatchBatch([]alert.Finding{waf, unverified, login})
	if len(a.got()) != 2 || len(blocker.calls) != 0 {
		t.Fatalf("want two admission blocks and no legacy blocks, got %v and %v", a.got(), blocker.calls)
	}
	for _, ip := range []string{waf.SourceIP, login.SourceIP} {
		if rec := db.LookupIP(ip); rec == nil || rec.EventCount != 1 || !rec.AutoBlocked {
			t.Errorf("lost admission block for %s: %+v", ip, rec)
		}
	}
	if rec := db.LookupIP(unverified.SourceIP); rec != nil {
		t.Errorf("reload waived peer verification: %+v", rec)
	}
}
