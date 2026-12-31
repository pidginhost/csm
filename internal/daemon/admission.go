package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/health"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/verdict"
)

var _ health.AdmissionProvider = (*Daemon)(nil)

// ownerKeepsDryRunExamples is set once an admission owner that runs blocks
// starts. It then writes, prunes and purges the dry_run_blocks bucket alone,
// and the legacy recorder, prune and purge leave the bucket to
// it.
var ownerKeepsDryRunExamples atomic.Bool

// recordLegacyDryRunBlock is the legacy engine's dry-run recorder: it keeps
// the block a dry run skipped, unless an admission owner keeps the bucket.
func recordLegacyDryRunBlock(ip, reason string, timeout time.Duration) {
	if db := store.Global(); db != nil && !ownerKeepsDryRunExamples.Load() {
		db.RecordDryRunBlock(ip, reason, timeout)
	}
}

// pruneLegacyDryRunBlocks ages out dry_run_blocks records older than a
// week, unless an admission owner keeps the bucket.
func pruneLegacyDryRunBlocks() {
	if sdb := store.Global(); sdb != nil && !ownerKeepsDryRunExamples.Load() {
		sdb.PurgeDryRunBlocksOlderThan(time.Now().Add(-7 * 24 * time.Hour))
	}
}

// setResponseAdmission wires the response funnels; tests observe it.
var setResponseAdmission = checks.SetResponseAdmission

// startAdmission makes the daemon the owner of the admission ledger: the
// one handle on the state database's ledger. Every automatic response the
// legacy funnels select is also handed to it. With the firewall on and
// outside observe mode the owner runs on the firewall engine: a dry-run
// policy forecasts, and a live one applies block picks, which the funnels
// then leave to it. Otherwise it only previews.
func (d *Daemon) startAdmission() {
	d.startAdmissionWith(d.admissionOptions(store.Global()))
}

func admissionUsesFirewall(cfg *config.Config) bool {
	return cfg != nil && cfg.Firewall != nil && cfg.Firewall.Enabled && !cfg.ObserveMode()
}

func (d *Daemon) admissionOptions(db *store.DB) admissionowner.Options {
	// The firewall reads its family settings at start, as this does.
	ipv6 := d.cfg.Firewall != nil && d.cfg.Firewall.IPv6
	var blocks func() admissionowner.BlockEngine
	if admissionUsesFirewall(d.cfg) {
		blocks = d.admissionBlocks
	}
	return admissionowner.Options{
		DB: db, StatePath: d.cfg.StatePath,
		Ceiling: func() (uint32, string) { return d.currentCfg().AdmissionCeiling() },
		Clock:   admissionowner.ReadClock,

		ClockSynchronized: admissionowner.ClockSynchronized,
		ClockTrusted: func() {
			if e := d.blockEngine.Load(); e != nil {
				_ = e.ReleaseClock() // releaseFirewallClock repeats and reports it
			}
		},

		Inventory:      admissionInventory,
		LegacySpend:    checks.LegacyBlockSpend,
		LegacyHandover: checks.LegacyHandover,
		ObserveBlock:   checks.ObserveAdmissionBlock,
		WriteAudit:     actionlog.WriteDurableBatch,
		Applied:        d.deliverAppliedBlocks,
		Deliver:        d.deliverAdmissionNotices,
		Blocks:         blocks,
		EngineStarting: func() bool { return !d.firewallStarted.Load() },

		QueuedCentralBlocks: d.appliedBlocks.centralPending,
		Claimed: func(claims []admission.BlockClaim) {
			if !d.appliedBlocks.addClaims(claims) {
				csmlog.Warn("admission local claims not recorded; applied-block queue full or stopped", "claims", len(claims))
			}
		},
		// A dry-run summary is a preview: history only.
		DeliverSummary: func(ctx context.Context, f alert.Finding) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return d.store.AppendHistoryDurable([]alert.Finding{f})
		},
		Expiry:      func(c admission.Candidate) time.Duration { return previewExpiry(d.currentCfg(), c) },
		BlockExpiry: func() time.Duration { return parseBlockExpiry(d.currentCfg().AutoResponse.BlockExpiry) },
		Caps:        func() admission.Caps { return admission.Caps{IPv6: ipv6} },
		Policy:      d.executionPolicy,
		Standing:    d.knownCustomers.TargetStanding,
		Collateral: func(p netip.Prefix) (string, bool) {
			return checks.RangeCollateral(d.currentCfg(), p)
		},
		C2Listed: func(a netip.Addr) bool { return checks.C2Listed(d.currentCfg(), a) },
		// The owner goroutine runs this: a full alert queue drops and
		// counts the alerts at once rather than stall admission.
		Withheld: func(ws []admissionowner.Withhold) {
			for _, f := range withheldCustomerFindings(ws, time.Now()) {
				if !alert.TryEnqueue(d.alertCh, f) {
					atomic.AddInt64(&d.droppedAlerts, 1)
				}
			}
		},
	}
}

// withheldCustomerFindings are the alerts for blocks withheld because a
// customer logged in from their target: one per block, named by the target
// and the account so the alert state repeats each at most once a day.
func withheldCustomerFindings(ws []admissionowner.Withhold, now time.Time) []alert.Finding {
	findings := make([]alert.Finding, 0, len(ws))
	seenRanges := make(map[string]bool)
	for _, w := range ws {
		// The canonical key also names the transport and port of a service.
		_, target, _ := strings.Cut(w.Target.Key(), ":")
		key := target + "|" + w.Account
		source, reason := "", "range covers the customer's address"
		if addr, ok := w.Target.Addr(); ok {
			source, reason = addr.String(), "request based only on outside intel"
		} else if seenRanges[key] {
			continue
		} else {
			seenRanges[key] = true
		}
		findings = append(findings, alert.Finding{
			Check: "auto_block_withheld_customer", Severity: alert.High, SourceIP: source,
			Message:   "Automatic block withheld for " + target + ": recent customer login by " + w.Account,
			Details:   "Account: " + w.Account + "\nEntry: " + w.Entry.String() + "\nCheck: " + w.Check + "\nReason: " + reason,
			DedupKey:  key,
			Timestamp: now,
		})
	}
	return findings
}

// admissionBlocks is the engine the admission owner runs on: none, as an
// untyped nil, until the firewall has applied its state.
func (d *Daemon) admissionBlocks() admissionowner.BlockEngine {
	if e := d.blockEngine.Load(); e != nil {
		return e
	}
	return nil
}

// executionPolicy is the execution policy of the live config, read with its
// response epoch from one publication.
func (d *Daemon) executionPolicy() admissionowner.ExecutionPolicy {
	cfg, epoch := config.ActiveEpoch()
	if cfg == nil {
		return admissionowner.ExecutionPolicy{}
	}
	limit, source := cfg.AdmissionCeiling()
	lease := parseBlockExpiry(cfg.AutoResponse.BlockExpiry)
	// The epoch-bound client preserves the configured signature policy.
	client := newVerdictClient(cfg)
	// The long and netblock rules' windows are clamped to the admission
	// history; the legacy trackers keep the configured spans.
	count, _ := checks.PermBlockLimits(cfg)
	var networks map[string]uint
	return admissionowner.ExecutionPolicy{
		Epoch: epoch, Observe: cfg.ObserveMode(), DryRun: cfg.AutoResponseDryRunEnabled(),
		VerdictEnabled: cfg.AutoResponse.VerdictCallback.Enabled,
		VerdictTimeout: time.Duration(cfg.AutoResponse.VerdictCallback.TimeoutSec) * time.Second,
		CeilingLimit:   limit, CeilingSource: source,
		Expiry:      func(c admission.Candidate) time.Duration { return previewExpiry(cfg, c) },
		BlockExpiry: lease,
		Long:        admission.LongPolicy{Enabled: cfg.AutoResponse.PermBlock, Count: count, Interval: cfg.PermBlockIntervalDuration()},
		Netblock:    admission.NetblockPolicy{Enabled: cfg.AutoResponse.NetBlock, Threshold: checks.NetBlockThreshold(cfg), Window: cfg.NetBlockWindowDuration()},
		AskVerdict: func(ctx context.Context, ip, reason string) (verdict.Response, error) {
			return client.Ask(ctx, verdict.Request{IP: ip, Reason: reason, Severity: "auto", Source: "auto_response"})
		},
		Prepare: func(load func() ([]string, error)) error {
			clear(networks)
			live, db := config.Active(), getGeoIPDB()
			if live == nil || len(live.Thresholds.HTTPASNCrawlReverseProxyASNs) == 0 || !db.HasASN() {
				return nil
			}
			ips, err := load()
			if err != nil {
				return err
			}
			for _, info := range db.LookupAll(ips) {
				if !info.Unavailable && info.ASN != 0 {
					if networks == nil {
						networks = make(map[string]uint)
					}
					networks[info.IP] = info.ASN
				}
			}
			return nil
		},
		// Switches outside auto_response change without a new epoch, so
		// queued work is tested against the config live at each turn.
		// A queued block of an address that became a trusted proxy or a
		// known edge ends too, as the mint would refuse it now.
		Allows: func(c admission.Candidate, roots func() []admission.Evidence) bool {
			live := config.Active()
			return checks.AutomaticResponseAllowed(live, c.Key.Kind, c.Entry, c.Check) && !checks.BlocksAProxy(live, c, networks, roots)
		},
		BlockPaths: func() ([]admission.Entry, []string, []admission.Entry) {
			return admissionBlockPaths(config.Active(), lease)
		},
		ExecutableEntries: admissionExecutableEntries,
	}
}

// admissionExecutableEntries is the rollout list of entries whose automatic
// IP blocks admission runs while it executes, whatever their switches: a
// switched-off block is taken and refused, never applied by legacy.
var admissionExecutableEntries = []admission.Entry{admission.EntryScan, admission.EntryChallengeTimeout, admission.EntryIncident, admission.EntryIncidentSpray, admission.EntryCentral}

// admissionBlockPaths reads the live switches once for all three lists.
// The installed lease governs routing until the owner accepts a new
// policy. A range entry admission does not run is legacy's to apply, so a
// live owner previews it.
func admissionBlockPaths(cfg *config.Config, lease time.Duration) (entries []admission.Entry, flips []string, previewed []admission.Entry) {
	if cfg == nil {
		return nil, nil, nil
	}
	served := admissionServedChecks()
	if !checks.ASNCrawlDetectorEnabled(cfg) {
		delete(served, admission.EntryASNCrawl)
	}
	addPreview := func(e admission.Entry, lifetime time.Duration) bool {
		flip := admissionowner.PreviewFlip(e, lifetime, lease)
		if flip != "" {
			flips = append(flips, flip)
		}
		return flip != ""
	}
	for _, e := range admissionExecutableEntries {
		kind := admission.KindBlockIP
		if e.Range() {
			kind = admission.KindBlockSubnet
		}
		allowed := func(check string) bool {
			return checks.AutomaticResponseAllowed(cfg, kind, e, check)
		}
		if !slices.ContainsFunc(served[e], allowed) {
			continue
		}
		switch e {
		case admission.EntryCentral:
			if addPreview(e, centralBlockTTL) {
				continue // Central has only this block lifetime.
			}
		case admission.EntryIncident, admission.EntryIncidentSpray:
			// Admission runs the week-long second step under any lease.
			addPreview(e, admission.LongLifetime)
		case admission.EntryScan:
			spray := sprayConfigFromThresholds(cfg)
			sprayAllowed := func(check string) bool {
				return slices.Contains(checks.MailSprayBlockChecks, check) && allowed(check)
			}
			if spray.Mode == sprayEnforce && spray.Window > 0 && slices.ContainsFunc(served[e], sprayAllowed) {
				addPreview(e, spray.BlockTTL)
			}
		}
		entries = append(entries, e)
	}
	for e := admission.EntryScan; e.Valid(); e++ {
		if !e.Range() || slices.Contains(admissionExecutableEntries, e) {
			continue
		}
		if slices.ContainsFunc(served[e], func(check string) bool {
			return checks.AutomaticResponseAllowed(cfg, admission.KindBlockSubnet, e, check)
		}) {
			previewed = append(previewed, e)
		}
	}
	slices.Sort(flips)
	return entries, slices.Compact(flips), previewed
}

// admissionServedChecks maps each entry to the checks it serves.
func admissionServedChecks() map[admission.Entry][]string {
	served := map[admission.Entry][]string{}
	for _, p := range checkpolicy.ProducerTable() {
		served[p.Spec.Entry] = append(served[p.Spec.Entry], p.Spec.Checks...)
	}
	for _, spec := range checkpolicy.DerivedEntries() {
		served[spec.Entry] = append(served[spec.Entry], spec.Checks...)
	}
	return served
}

// newVerdictClient is the verdict callback client cfg configures.
func newVerdictClient(cfg *config.Config) *verdict.Client {
	vc := cfg.AutoResponse.VerdictCallback
	return verdict.New(verdict.Config{
		URL:                      vc.URL,
		HMACSecret:               vc.HMACSecret,
		HMACSecretEnv:            vc.HMACSecretEnv,
		RequireResponseSignature: vc.RequireResponseSignature,
		AllowUnsigned:            vc.AllowUnsigned,
		Timeout:                  time.Duration(vc.TimeoutSec) * time.Second,
	})
}

// previewExpiry is how long the response c asks for would last under cfg:
// each entry keeps the lifetime its legacy path applies.
func previewExpiry(cfg *config.Config, c admission.Candidate) time.Duration {
	switch {
	case c.Entry == admission.EntryCentral && c.Key.Kind == admission.KindChallenge:
		return centralChallengeTTL
	case c.Entry == admission.EntryCentral:
		return centralBlockTTL
	case c.Key.Kind == admission.KindChallenge:
		return checks.ChallengeDuration
	case c.Entry == admission.EntryASNCrawl:
		return parseBlockExpiry(cfg.AutoResponse.HTTPASNCrawlTempban)
	}
	return parseBlockExpiry(cfg.AutoResponse.BlockExpiry)
}

// admissionInventory is one complete read of the hosting inventory as the
// ledger observes it.
func admissionInventory() (admission.InventoryObservation, error) {
	s, err := checks.HostingInventory()
	if err != nil {
		return admission.InventoryObservation{}, err
	}
	return admission.InventoryObservation{Accounts: s.Accounts, Domains: s.Domains, AmbiguousDomains: s.AmbiguousDomains, Incarnations: s.Incarnations}, nil
}

func (d *Daemon) startAdmissionWith(opts admissionowner.Options) {
	if d.admission != nil {
		return
	}
	// The owner mints from its start: publish the web server state first.
	d.refreshHTTPRewrite()
	d.admission = admissionowner.Start(opts)
	ownerKeepsDryRunExamples.Store(d.admission.OwnsDryRunExamples())
	setResponseAdmission(checks.AdmitFindings(d.admission))
	d.registerQueueSource("admission", d.admission)
	if st := d.admission.Status(); st != nil && st.Owner != nil && st.Owner.Error != "" {
		csmlog.Warn("admission ledger unavailable; retrying", "err", st.Owner.Error)
	}
}

// deliverAdmissionNotices is the independent health path: history and a
// direct dispatch, as protection_queue_degraded is sent. The finding
// channel, suppressions and automatic response are never involved, since
// the failure being reported may be in them. A preview is recorded only.
func (d *Daemon) deliverAdmissionNotices(findings []alert.Finding, preview bool) error {
	if preview {
		return d.store.AppendHistoryDurable(findings)
	}
	d.store.AppendHistory(findings)
	return alert.DispatchNotices(d.currentCfg(), findings)
}

// AdmissionStatus is the owner's last reading of the ledger, refreshed on
// its timer rather than per request.
func (d *Daemon) AdmissionStatus() *health.AdmissionStatus {
	if d.admission == nil {
		return nil
	}
	return d.admission.Status()
}

func (d *Daemon) reloadAdmission() {
	if d.admission == nil {
		return
	}
	err := d.admission.Reload()
	switch {
	case errors.Is(err, admissionowner.ErrPolicy):
		d.emitReloadFinding(alert.Critical, "config_reload_error",
			"config reload: automatic execution is held: "+err.Error())
	case err != nil:
		csmlog.Warn("admission ceiling not reloaded", "err", err)
	}
}

func (d *Daemon) stopAdmission() {
	if d.admission != nil {
		setResponseAdmission(nil)
		d.admission.Stop()
	}
}
