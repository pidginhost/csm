package daemon

import (
	"crypto/ed25519"
	"encoding/hex"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/reporting"
)

const (
	abuseReportSpoolFile    = "abuse_reports.db"
	abuseReportSpoolDefault = 10000
	abuseReportQueueDefault = abuseReportSpoolDefault
)

// abuseReportDrainEvery is var so a test can watch a delivery pass.
var abuseReportDrainEvery = time.Minute

// abuseReportFirebreak returns the predicate that keeps protected addresses
// out of abuse reports. Var so tests that report documentation-range
// fixtures can lift it.
var abuseReportFirebreak = func(d *Daemon) func(string) bool { return d.centralFirebreak() }

// startAbuseReporting wires the abuse reporter from config: it sets
// alert.ReportHook so confirmed-abuse findings are gated, minimized, and
// queued for spooling, and returns the spool drain loop to run as a supervised
// goroutine.
// It returns nil when reporting is disabled or misconfigured (logged), leaving
// the alert path untouched.
func (d *Daemon) startAbuseReporting() func() {
	alert.SetReportHook(nil)
	// Answer the reputation check on every path, once the spam source
	// detector, if any, is in place. Scans before this get no answer.
	defer checks.SetSharedSendersHealth(d.sharedSendersHealth)

	rc := d.cfg.Reputation.Report
	if !rc.Enabled {
		return nil
	}
	targets := buildReportTargets(rc.Targets)
	if len(targets) == 0 {
		log.Printf("abuse-reporting: enabled but no usable targets configured; reporting stays off")
		return nil
	}
	enabled := classSet(rc.Classes)
	if len(enabled) == 0 {
		log.Printf("abuse-reporting: enabled but no valid classes configured; reporting stays off")
		return nil
	}
	// A failed read stops intake but does not withdraw the operator's
	// permission to send saved reports after a successful restart.
	webConfigured := enabled[reporting.ClassWebAttack]
	if webConfigured && !d.knownCustomers.loaded {
		log.Printf("abuse-reporting: customer history unavailable at startup. Web attack reports are paused until restart")
		delete(enabled, reporting.ClassWebAttack)
		if len(enabled) == 0 {
			return nil
		}
	}
	if enabled[reporting.ClassPHPRelay] {
		log.Printf("abuse-reporting: class php_relay is not reported at present: its address comes from a mail header a local account can forge")
	}

	if db := checks.GetThreatDB(); db != nil {
		if _, known := db.WhitelistStatus(""); !known {
			log.Printf("abuse-reporting: the threat whitelist could not be read in full; no new reports are queued until a restart reads it")
		}
	}

	spoolPath := rc.SpoolPath
	if spoolPath == "" {
		spoolPath = filepath.Join(d.cfg.StatePath, abuseReportSpoolFile)
	}
	max := rc.SpoolMax
	if max <= 0 {
		max = abuseReportSpoolDefault
	}
	spool, err := reporting.NewSpool(spoolPath, "reports", max)
	if err != nil {
		log.Printf("abuse-reporting: cannot open spool %s: %v; reporting stays off", spoolPath, err)
		return nil
	}

	spooler := reporting.NewSpooler(spool, reporting.NewSender(nil, nil), targets, abuseReportDrainEvery)
	// The same firebreak that guards central-intel actions keeps
	// infrastructure, Cloudflare edges and verified crawlers out of the
	// shared abuse set.
	firebreak := abuseReportFirebreak(d)
	gate := reporting.Gate{
		Enabled:   enabled,
		Protected: func(ip net.IP) bool { return firebreak(ip.String()) },
	}
	spam := d.newSpamSources(enabled)
	if spam != nil {
		gate.SharedSenders = spam.covers
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	d.abuseReportStop = stopCh
	d.abuseReportDone = doneCh
	// The lists can change while a report waits for its collector.
	spooler.CheckProtection = func(r reporting.Report) reporting.Protection {
		if firebreak(r.IP) {
			return reporting.ProtectionListed
		}
		// A stale shared sender list can last indefinitely. Discard these
		// reports so they cannot fill the queue.
		if r.Class == reporting.ClassSpam && (spam == nil || spam.covers(net.ParseIP(r.IP))) {
			return reporting.ProtectionListed
		}
		if r.Class == reporting.ClassWebAttack && !webConfigured {
			return reporting.ProtectionListed
		}
		return d.queuedReportProtection(r)
	}
	var withheld sync.Once
	var reads checks.WebPeerReads
	persist := func(q queuedReport) error {
		if _, err := q.address.Verify(&reads); err != nil {
			if admission.CauseOf(err) == admission.CauseRewrittenLog {
				withheld.Do(func() {
					log.Printf("abuse-reporting: a web finding was not reported: the web server may replace client addresses and the web peer log did not verify this one")
				})
			}
			return nil
		}
		if d.neverReported(q.report) {
			return nil
		}
		return spooler.Enqueue(q.report)
	}
	consumer := newAbuseReportConsumer(stopCh, abuseReportQueueSize(max), abuseReportDrainEvery, persist, spooler.DrainOnce)
	d.registerQueueSource("abuse_reporting", abuseReportQueues{ingress: consumer, spool: spool})
	alert.SetReportHook(func(f alert.Finding) {
		if r, ok := abuseReportFor(gate, f); ok {
			consumer.enqueue(queuedReport{report: r, address: checks.WebAddressFor(f)})
		}
	})
	if spam != nil {
		// Started after the hook, so every finding it raises can be reported.
		d.startSpamSources(spam)
	}
	log.Printf("abuse-reporting: enabled for %d target(s), %d class(es)", len(targets), len(enabled))

	return func() {
		defer close(doneCh)
		defer func() {
			alert.SetReportHook(nil)
			_ = spool.Close()
		}()
		consumer.run()
	}
}

// abuseReportFor returns the report gate allows for f. Other hosts act on a
// report, so it never names an address someone other than the client chose.
func abuseReportFor(gate reporting.Gate, f alert.Finding) (reporting.Report, bool) {
	if checkpolicy.UnverifiedAddress(f.Check, f.Observation.Producer) {
		return reporting.Report{}, false
	}
	r, ok := gate.Consider(f)
	if !ok || r.Class != reporting.ClassWebAttack {
		return r, ok
	}
	// A partial log line can resemble a denial even without address
	// rewriting. Only a complete record gets a ModSecurity producer.
	if f.Observation.Producer == "" || checks.CustomerStanding(r.IP) {
		return reporting.Report{}, false
	}
	return r, true
}

// customerWebAttack reports whether r names a known customer for a web attack.
// Site owners trip the web firewall on their own sites, and other servers must
// not act on that.
func customerWebAttack(r reporting.Report) bool {
	return r.Class == reporting.ClassWebAttack && checks.CustomerStanding(r.IP)
}

// neverReported reports whether a new report must be withheld. A list that
// cannot be read refuses it: a wrong report harms other servers, a missed one
// does not.
func (d *Daemon) neverReported(r reporting.Report) bool {
	if customerWebAttack(r) {
		return true
	}
	protected, known := d.reportProtection(r)
	return protected || !known
}

// Logins made during downtime can give an address standing. Keep accepting
// reports for the spool while replay catches up, but wait to send them.
func (d *Daemon) queuedReportProtection(r reporting.Report) reporting.Protection {
	if customerWebAttack(r) {
		return reporting.ProtectionListed
	}
	if r.Class == reporting.ClassWebAttack && !d.knownCustomers.loaded {
		return reporting.ProtectionPending
	}
	if r.Class == reporting.ClassWebAttack && d.logReplay != nil {
		select {
		case <-d.logReplay.live:
		default:
			return reporting.ProtectionPending
		}
		// Stopping mid-replay also releases the live readers.
		select {
		case <-d.stopCh:
			return reporting.ProtectionPending
		default:
		}
	}
	return reporting.ListProtection(d.reportProtection(r))
}

// reportProtection checks whether the address is local or on a protected
// list. The lists are read live, and known is false when one cannot be.
// Firewall lookups can wait for a rule change, so this stays off the alert path.
func (d *Daemon) reportProtection(r reporting.Report) (protected, known bool) {
	ip := r.IP
	addr := net.ParseIP(ip)
	if local, readable := netutil.IsHostLocal(addr); local || !readable {
		return local, readable
	}
	// A startup retry may have a fresh engine after the previous attempt
	// kept an unreadable list aside. Missing state is only normal otherwise.
	if d.firewallStateSetAside() != "" {
		if _, err := os.Stat(filepath.Join(d.cfg.StatePath, "firewall", "state.json")); err != nil {
			return false, false
		}
	}
	engine := d.blockEngine.Load()
	if engine != nil {
		if listed, readable := engine.ReportProtection(addr); listed || !readable {
			return listed, readable
		}
	} else {
		// The saved list still applies when the firewall is off or failed to start.
		state, err := firewall.LoadState(d.cfg.StatePath)
		if err != nil {
			return false, false
		}
		if state.AllowsAddress(addr, time.Now()) {
			return true, true
		}
	}

	// Read the live lists after waiting for the firewall, without holding
	// its lock. An answer from a replaced engine cannot authorize a report.
	db := checks.GetThreatDB()
	if db == nil {
		return false, false
	}
	listed, readable := db.WhitelistStatus(ip)
	listed = listed || checks.IsTrustedProxy(ip, d.currentCfg())
	// A login can arrive while the worker waits for the firewall or whitelist.
	if customerWebAttack(r) {
		return true, true
	}
	return listed, readable && d.blockEngine.Load() == engine
}

type abuseReportQueues struct {
	ingress *abuseReportConsumer
	spool   *reporting.Spool
}

func (q abuseReportQueues) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	statuses := q.ingress.QueueStatuses(now)
	for name, status := range q.spool.QueueStatuses(now) {
		statuses[name] = status
	}
	return statuses
}

func (d *Daemon) stopAbuseReporting() {
	// No answer from here on, so a scan during shutdown cannot read the
	// detector's absence as a current list and clear a warning.
	checks.SetSharedSendersHealth(nil)
	// Run has stopped the log watchers by now, so this final save holds every
	// spam scan they read.
	if r := d.spamSources.Swap(nil); r != nil {
		r.stop()
	}
	if d.abuseReportStop == nil {
		return
	}
	close(d.abuseReportStop)
	<-d.abuseReportDone
	d.abuseReportStop = nil
	d.abuseReportDone = nil
}

func abuseReportQueueSize(spoolMax int) int {
	if spoolMax > 0 && spoolMax < abuseReportQueueDefault {
		return spoolMax
	}
	return abuseReportQueueDefault
}

// classSet parses configured class names into the set the gate accepts,
// skipping unknown values with a log line.
func classSet(names []string) map[reporting.Class]bool {
	known := map[reporting.Class]bool{
		reporting.ClassBruteforce:         true,
		reporting.ClassPHPRelay:           true,
		reporting.ClassCredentialStuffing: true,
		reporting.ClassBadASNEgress:       true,
		reporting.ClassSpam:               true,
		reporting.ClassWebAttack:          true,
	}
	out := make(map[reporting.Class]bool)
	for _, n := range names {
		c := reporting.Class(n)
		if known[c] {
			out[c] = true
		} else {
			log.Printf("abuse-reporting: ignoring unknown report class %q", n)
		}
	}
	return out
}

// reportTargetConfig mirrors the per-target config shape; declared so the
// builder takes a concrete slice type from the anonymous struct in config.
type reportTargetConfig = struct {
	Name      string `yaml:"name"`
	URL       string `yaml:"url"`
	Transport string `yaml:"transport"`
	NodeID    string `yaml:"node_id"`
	KeyID     string `yaml:"key_id"`
	KeyEnv    string `yaml:"key_env"`
	TokenEnv  string `yaml:"token_env"`
}

// buildReportTargets resolves configured targets into sender targets, reading
// key material from the environment. Invalid targets are skipped with a log
// line rather than failing startup.
func buildReportTargets(cfgTargets []reportTargetConfig) []reporting.Target {
	var targets []reporting.Target
	for _, ct := range cfgTargets {
		if ct.Name == "" || ct.URL == "" || ct.NodeID == "" || ct.KeyID == "" {
			log.Printf("abuse-reporting: skipping target with missing name/url/node_id/key_id")
			continue
		}
		if err := reporting.ValidateTargetURL(ct.URL); err != nil {
			log.Printf("abuse-reporting: target %q: URL must be HTTPS or loopback HTTP; skipping", ct.Name)
			continue
		}
		t := reporting.Target{
			Name:   ct.Name,
			URL:    ct.URL,
			NodeID: ct.NodeID,
			KeyID:  ct.KeyID,
		}
		secret := os.Getenv(ct.KeyEnv)
		switch reporting.Transport(ct.Transport) {
		case reporting.TransportEd25519:
			raw, err := hex.DecodeString(secret)
			if err != nil || len(raw) != ed25519.PrivateKeySize {
				log.Printf("abuse-reporting: target %q: configured key_env must hold a 64-byte hex Ed25519 key; skipping", ct.Name)
				continue
			}
			t.Transport = reporting.TransportEd25519
			t.Ed25519Key = ed25519.PrivateKey(raw)
		case reporting.TransportHMAC:
			if secret == "" {
				log.Printf("abuse-reporting: target %q: configured key_env is empty; skipping", ct.Name)
				continue
			}
			t.Transport = reporting.TransportHMAC
			t.HMACSecret = []byte(secret)
			if ct.TokenEnv != "" {
				t.BearerToken = os.Getenv(ct.TokenEnv)
			}
		default:
			log.Printf("abuse-reporting: target %q: unknown transport %q; skipping", ct.Name, ct.Transport)
			continue
		}
		targets = append(targets, t)
	}
	return targets
}

// centralSigner resolves reputation.central.auth_target to the report target
// whose Ed25519 node key signs central pulls. It reports false when the name
// matches no single target or that target cannot sign, so the caller never
// falls back to unsigned pulls.
func centralSigner(name string, cfgTargets []reportTargetConfig) (reporting.Target, bool) {
	var found []reportTargetConfig
	for _, ct := range cfgTargets {
		if ct.Name == name {
			found = append(found, ct)
		}
	}
	if len(found) != 1 {
		return reporting.Target{}, false
	}
	ct := found[0]
	raw, err := hex.DecodeString(os.Getenv(ct.KeyEnv))
	if reporting.Transport(ct.Transport) != reporting.TransportEd25519 || ct.NodeID == "" || ct.KeyID == "" ||
		err != nil || len(raw) != ed25519.PrivateKeySize {
		return reporting.Target{}, false
	}
	key := ed25519.PrivateKey(raw)
	// A mismatched public-key suffix produces signatures that cannot verify.
	if !key.Equal(ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])) {
		return reporting.Target{}, false
	}
	return reporting.Target{
		Name: ct.Name, URL: ct.URL, Transport: reporting.TransportEd25519,
		NodeID: ct.NodeID, KeyID: ct.KeyID, Ed25519Key: key,
	}, true
}
