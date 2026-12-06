package daemon

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/alert"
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
		Ceiling:        func() (uint32, string) { return d.currentCfg().AdmissionCeiling() },
		Clock:          admissionowner.ReadClock,
		Inventory:      admissionowner.Inventory,
		LegacySpend:    checks.LegacyBlockSpend,
		LegacyHandover: checks.LegacyHandover,
		WriteAudit:     actionlog.WriteDurableBatch,
		Applied:        d.consumeAppliedBlocks,
		Deliver:        d.deliverAdmissionNotices,
		Blocks:         blocks,
		EngineStarting: func() bool { return !d.firewallStarted.Load() },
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
	}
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
	// The epoch-bound client preserves the configured signature policy.
	client := newVerdictClient(cfg)
	// The long rule's window is clamped to the admission history; the
	// legacy tracker keeps the unclamped interval.
	count, _ := checks.PermBlockLimits(cfg)
	return admissionowner.ExecutionPolicy{
		Epoch: epoch, Observe: cfg.ObserveMode(), DryRun: cfg.AutoResponseDryRunEnabled(),
		VerdictEnabled: cfg.AutoResponse.VerdictCallback.Enabled,
		VerdictTimeout: time.Duration(cfg.AutoResponse.VerdictCallback.TimeoutSec) * time.Second,
		CeilingLimit:   limit, CeilingSource: source,
		Expiry:      func(c admission.Candidate) time.Duration { return previewExpiry(cfg, c) },
		BlockExpiry: parseBlockExpiry(cfg.AutoResponse.BlockExpiry),
		Long:        admission.LongPolicy{Enabled: cfg.AutoResponse.PermBlock, Count: count, Interval: cfg.PermBlockIntervalDuration()},
		AskVerdict: func(ctx context.Context, ip, reason string) (verdict.Response, error) {
			return client.Ask(ctx, verdict.Request{IP: ip, Reason: reason, Severity: "auto", Source: "auto_response"})
		},
		// Switches outside auto_response change without a new epoch, so
		// queued work is tested against the config live at each turn.
		// A queued block of an address that became a trusted proxy or a
		// known edge ends too, as the mint would refuse it now.
		Allows: func(c admission.Candidate, roots func() []admission.Evidence) bool {
			live := config.Active()
			return checks.AutomaticResponseAllowed(live, c.Key.Kind, c.Entry, c.Check) && !checks.BlocksAProxy(live, c, roots)
		},
		BlockEntries:      func() []admission.Entry { return admissionBlockEntries(config.Active()) },
		PreviewFlips:      func() []string { return admissionPreviewFlips(config.Active()) },
		ExecutableEntries: admissionExecutableEntries,
	}
}

// admissionExecutableEntries is the rollout list of entries whose automatic
// IP blocks admission runs while it executes, whatever their switches: a
// switched-off block is taken and refused, never applied by legacy.
var admissionExecutableEntries = []admission.Entry{admission.EntryScan, admission.EntryChallengeTimeout, admission.EntryIncident, admission.EntryIncidentSpray, admission.EntryCentral}

// admissionBlockEntries lists the entries whose automatic IP blocks cfg
// lets admission run: each allows a block for some check it serves. A
// central block outlasts a block lease shorter than a day, so it then stays
// on the legacy path.
func admissionBlockEntries(cfg *config.Config) []admission.Entry {
	if cfg == nil {
		return nil
	}
	served := admissionServedChecks()
	var out []admission.Entry
	for _, e := range admissionExecutableEntries {
		if e == admission.EntryCentral && parseBlockExpiry(cfg.AutoResponse.BlockExpiry) < centralBlockTTL {
			continue
		}
		if admissionAllowsBlock(cfg, e, served[e]) {
			out = append(out, e)
		}
	}
	return out
}

// mailSprayBlockChecks are the checks an enforce mode mail spray block
// arrives under, through the scan entry.
var mailSprayBlockChecks = []string{"smtp_bruteforce", "mail_bruteforce", "mail_account_compromised"}

// admissionPreviewFlips lists, sorted, the preview flips whose blocks cfg
// lets reach admission while its block lease leaves them to legacy:
// incident ladder rungs of 7 and 30 days, a day-long central block, and
// enforce mode mail spray blocks. PreviewFlip decides each, as it labels
// the previews themselves.
func admissionPreviewFlips(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	served := admissionServedChecks()
	lease := parseBlockExpiry(cfg.AutoResponse.BlockExpiry)
	var out []string
	add := func(e admission.Entry, names []string, lifetime time.Duration) {
		if flip := admissionowner.PreviewFlip(e, lifetime, lease); flip != "" && admissionAllowsBlock(cfg, e, names) {
			out = append(out, flip)
		}
	}
	for _, e := range []admission.Entry{admission.EntryIncident, admission.EntryIncidentSpray} {
		add(e, served[e], 7*24*time.Hour)
		add(e, served[e], admission.LongLifetime)
	}
	add(admission.EntryCentral, served[admission.EntryCentral], centralBlockTTL)
	if spray := sprayConfigFromThresholds(cfg); spray.Mode == sprayEnforce && spray.Window > 0 {
		add(admission.EntryScan, mailSprayBlockChecks, spray.BlockTTL)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// admissionServedChecks maps each entry to the checks it serves.
func admissionServedChecks() map[admission.Entry][]string {
	served := map[admission.Entry][]string{}
	for _, p := range checks.ProducerTable() {
		served[p.Spec.Entry] = append(served[p.Spec.Entry], p.Spec.Checks...)
	}
	for _, spec := range checks.DerivedEntries() {
		served[spec.Entry] = append(served[spec.Entry], spec.Checks...)
	}
	return served
}

// admissionAllowsBlock reports whether cfg allows an automatic IP block on
// entry for one of checks.
func admissionAllowsBlock(cfg *config.Config, e admission.Entry, served []string) bool {
	return slices.ContainsFunc(served, func(check string) bool {
		return checks.AutomaticResponseAllowed(cfg, admission.KindBlockIP, e, check)
	})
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

func (d *Daemon) startAdmissionWith(opts admissionowner.Options) {
	if d.admission != nil {
		return
	}
	// The owner mints from its start: publish the web server state first.
	d.refreshHTTPRewrite()
	d.admission = admissionowner.Start(opts)
	ownerKeepsDryRunExamples.Store(d.admission.OwnsDryRunExamples())
	setResponseAdmission(d.admission)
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
