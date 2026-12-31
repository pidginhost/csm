package incident

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

// ErrIncidentNotFound is returned when SetStatus or other lookups
// target an unknown incident id.
var ErrIncidentNotFound = errors.New("incident: not found")

// maxIncidentFindings and maxIncidentTimeline cap the per-incident
// fingerprint slice and operator-visible timeline so a long-running
// open incident with sustained low-severity traffic does not grow
// memory and persistence payloads without bound. Eviction keeps the
// first half (incident-opening context an operator needs to root-
// cause the incident) and the most recent half (so the timeline
// reflects current activity). Operators reading the timeline see a
// gap marker via the appended IncidentEvent that the cap fires.
const (
	maxIncidentFindings              = 5000
	maxIncidentTimeline              = 500
	incidentFingerprintTruncatedMark = "...truncated:"
	incidentTimelineTruncatedKind    = "truncated"
)

// incidentMergeWindow is the time gap inside which two findings with the
// same correlation key are considered the same incident. Named constant
// per project convention; config exposure deferred until operators ask.
const incidentMergeWindow = 15 * time.Minute

// incidentPersistDebounce bounds how often a bookkeeping-only merge (a
// finding that appends fingerprint/timeline but does not change status,
// severity, or kind) rewrites the whole incident blob to the store. A busy
// incident under sustained attack would otherwise fsync a ~100-300KB blob on
// every finding; instead those writes coalesce to at most one per window.
// State-changing transitions always persist synchronously. Quiet bookkeeping
// waits for the next mutation or explicit flush; there is no periodic writer.
const incidentPersistDebounce = 5 * time.Second

// CorrelatorConfig is reserved for future tunables and the persistence
// hook used by the daemon to write incidents to bbolt.
type CorrelatorConfig struct {
	// Persist receives ordered immutable snapshots; bookkeeping may coalesce.
	// Implementations must be quick and idempotent. Errors are logged and
	// counted without rolling back in-memory transitions. nil is memory-only.
	Persist func(Incident) error

	// OpenThreshold is the number of correlated findings required before
	// a thresholded finding opens an incident. Critical-severity findings and
	// check-specific first-hit signals always open immediately. Values <= 0
	// default to 1 (open on first finding) for backwards compatibility with
	// callers that expect the original behavior; the daemon explicitly
	// configures 2 to suppress one-shot scanner noise.
	OpenThreshold int

	// SpraySuppression turns on the credential-spray super-incident
	// path. When zero the detector is not constructed and OnFinding
	// follows the legacy per-mailbox correlation path. Default-off.
	SpraySuppression SpraySuppressionConfig

	// IsWhitelisted is consulted before a source-IP finding can anchor
	// incident correlation and by the spray detector to skip IPs the
	// operator has marked as known-good (e.g. internal mail relays).
	// nil short-circuits to "no IPs whitelisted".
	IsWhitelisted func(ip string) bool

	// CustomerStanding reports an address a customer logged in from. Its
	// repeat blocks keep the configured length. It runs under the
	// correlator's lock: it must be quick and must not call back. nil means
	// no address has standing.
	CustomerStanding func(ip string) bool

	// CurrentBlockExpiry reads the active first rung after a reload.
	// Like CustomerStanding it runs under the correlator lock.
	CurrentBlockExpiry func() time.Duration

	// CanSprayBlock is consulted immediately before recording a
	// credential_spray block request. nil means "allowed" when
	// OnSprayBlock is present. Implementations must be quick and must
	// not call back into the correlator.
	CanSprayBlock func() bool

	// OnSprayBlock is invoked once per IP when the credential_spray
	// detector decides the IP should be hard-blocked, based on
	// SpraySuppression.BlockAtSeverity. The callback runs after the
	// correlator mutex is released so firewall or verdict latency does
	// not stall incident ingestion. nil disables the hand-off; the spray
	// super-incident still opens and escalates, but no firewall action
	// fires. BlockLive means the request is settled. BlockDeclined means
	// dry-run, transient failure, or an upstream gate refused. The audit
	// "credential_spray_block_requested" action is appended for a live
	// block or once a pending one applies, so operators cannot mistake a
	// declined request for an enforced block. findingID identifies the latest
	// eligible source observation, or is empty for an older unlinked timeline.
	// root retains that observation's evidence or mint refusal; the zero
	// value means the incident kept none (restored incidents keep none).
	OnSprayBlock func(ip, reason string, ttl time.Duration, findingID string, root PreparedRoot) BlockAnswer

	// AutoBlock turns on the generic incident-driven firewall hand-off
	// for non-spray kinds. Independent of SpraySuppression; applies when
	// an incident has exactly one unambiguous remote IP and its kind is
	// allowed by AutoBlock.Kinds (empty = any). Default-zero means the
	// path is dormant.
	AutoBlock IncidentAutoBlockConfig

	// CanIncidentBlock is consulted immediately before recording a
	// generic incident block request. nil means "allowed" when
	// OnIncidentBlock is present. Lets the daemon recheck
	// auto_response.enabled / block_ips at decision time so SIGHUP
	// edits take effect without rebuilding the correlator.
	CanIncidentBlock func() bool

	// AddressEvidence reports whether a finding of check at sev names an
	// attacker by its address; the daemon passes checkpolicy.AddressEvidence.
	// Automatic incident and spray blocks only request an address such a
	// finding named. nil refuses every block.
	AddressEvidence func(check string, sev alert.Severity) bool

	// UnverifiedAddress reports whether a finding of check stamped by
	// producer cannot attest its address: a syslog file line, or older
	// stored evidence that never recorded its producer. The daemon passes
	// checkpolicy.UnverifiedAddress. A nil callback skips this lookup.
	UnverifiedAddress func(check, producer string) bool

	// OnIncidentBlock fires when the generic auto-block gate trips. The
	// callback runs after the correlator mutex is released and answers
	// BlockLive only when the request is settled. Dry-run, disabled, and
	// failed attempts must answer BlockDeclined so the correlator can
	// retry on the next finding instead of latching the incident, and a
	// block left to admission BlockPending. nil disables the path even when
	// AutoBlock is configured.
	// findingID and root carry the same source attribution as OnSprayBlock.
	OnIncidentBlock func(ip, reason string, ttl time.Duration, findingID string, root PreparedRoot) BlockAnswer

	// Root prepares the finding's admission evidence and keeps a failed
	// mint with its finding until a later block can count that refusal.
	// The block answers this observation instead of minting its own root.
	// It is kept in memory only; nil keeps no roots.
	Root func(f alert.Finding) PreparedRoot

	// Now is the correlator's clock; nil means time.Now. A replay sets it to
	// each recorded finding's time.
	Now func() time.Time
}

// IncidentAutoBlockConfig drives the generic incident-driven firewall
// hand-off independent of credential-spray suppression. Operators turn
// it on once they have validated that incident severity is trustworthy
// (the daemon does not promote a finding to High/Critical without
// either an explicit per-check signal or the correlator's threshold
// gate).
type IncidentAutoBlockConfig struct {
	Enabled bool
	// BlockAtSeverity is the minimum incident severity that triggers
	// a firewall hand-off. "" / "high" / "critical". Comparison is
	// case-insensitive. Any other value is ignored so operator typos
	// cannot accidentally engage blocking.
	BlockAtSeverity string
	// BlockExpiry is the operator's configured auto-response block duration,
	// the first rung of the escalation ladder. Zero falls back to 24h.
	BlockExpiry time.Duration
	// Kinds, when non-empty, restricts the auto-block path to the
	// listed incident kinds. Empty means "every kind that carries one
	// unambiguous remote IP". Credential_spray is implicitly excluded
	// since the dedicated spray hand-off owns it.
	Kinds map[Kind]bool
}

// IsZero reports whether the config is unset; the correlator treats a
// zero value as "generic auto-block disabled" without touching
// defaults.
func (c IncidentAutoBlockConfig) IsZero() bool {
	return !c.Enabled && c.BlockAtSeverity == "" && len(c.Kinds) == 0
}

// counters holds the atomic tallies exposed via RegisterMetrics. Kept
// on the Correlator so a single instance owns its own metric state and
// tests can build isolated correlators without touching globals.
type counters struct {
	createdTotal         atomic.Uint64
	severityChangedTotal atomic.Uint64
	statusChangedTotal   atomic.Uint64
	findingsMergedTotal  atomic.Uint64
	compactedTotal       atomic.Uint64
	autoClosedTotal      atomic.Uint64
	autoCloseDryRunTotal atomic.Uint64
	sprayOpenedTotal     atomic.Uint64
	spraySuppressedTotal atomic.Uint64
	sprayDryRunTotal     atomic.Uint64
}

// Correlator groups findings into incidents. In-memory state; the
// daemon is responsible for wiring it to a store via CorrelatorConfig.Persist.
type Correlator struct {
	mu          sync.Mutex
	persistence *persistQueue
	cfg         CorrelatorConfig
	incidents   map[string]*Incident
	byKey       map[string]string
	pending     map[string]incomingFinding
	// A nil pending value keeps the in-flight slot occupied but discards
	// its result after an incident closes, even if it is reopened meanwhile.
	pendingSprayBlocks    map[string]*blockCall
	pendingIncidentBlocks map[string]*blockCall
	blockSaves            map[string]*queuedPersist
	openThreshold         int
	now                   func() time.Time
	counters              counters
	spray                 *sprayDetector
	// lastPersistAt records the wall-clock time of the most recent scheduled
	// store write per incident id, used to debounce bookkeeping-only merges.
	// Written under c.mu; cleared when the incident leaves c.incidents.
	lastPersistAt map[string]time.Time
}

// Keep a pending finding with its original evidence. Preparing a root
// may wait for a GeoIP worker and must happen before taking the lock.
type incomingFinding struct {
	alert.Finding
	at   time.Time
	root *PreparedRoot
}

// NewCorrelator returns a ready Correlator. Nothing to start; this type
// is purely callback-driven.
func NewCorrelator(cfg CorrelatorConfig) *Correlator {
	threshold := cfg.OpenThreshold
	if threshold < 1 {
		threshold = 1
	}
	c := &Correlator{
		cfg:                   cfg,
		persistence:           newPersistQueue(),
		incidents:             map[string]*Incident{},
		byKey:                 map[string]string{},
		pending:               map[string]incomingFinding{},
		pendingSprayBlocks:    map[string]*blockCall{},
		pendingIncidentBlocks: map[string]*blockCall{},
		blockSaves:            map[string]*queuedPersist{},
		openThreshold:         threshold,
		now:                   time.Now,
		lastPersistAt:         map[string]time.Time{},
	}
	if cfg.Now != nil {
		c.now = cfg.Now
	}
	c.spray = newSprayDetector(cfg.SpraySuppression, incidentMergeWindow, func() time.Time { return c.now() }, cfg.IsWhitelisted)
	return c
}

// OnFinding ingests a Finding. Returns the incident id (if attributable)
// and whether a new incident was created. Unattributable findings yield
// ("", false, nil). Findings subject to the threshold whose key has fewer
// than OpenThreshold prior findings inside the merge window are stashed in the
// pending map and yield ("", false, nil) too; they will only open an incident
// if the threshold is met inside the window.
func (c *Correlator) OnFinding(f alert.Finding) (string, bool, error) {
	key := KeyFor(f)
	if key.IsEmpty() {
		return "", false, nil
	}
	// A spray names its subnet in CIDRs; it is whitelisted and recorded as
	// the remote address exactly as when SourceIP held it.
	src := alert.AttackerAddress(f)
	if key.Host == "" && src != "" && c.cfg.IsWhitelisted != nil && c.cfg.IsWhitelisted(src) {
		return "", false, nil
	}
	in := incomingFinding{Finding: f}
	if src != "" && c.cfg.Root != nil && c.cfg.AddressEvidence != nil && c.cfg.AddressEvidence(f.Check, f.Severity) {
		root := c.cfg.Root(f)
		in.root = &root
	}
	var afterUnlock func()
	c.mu.Lock()
	defer func() {
		c.mu.Unlock()
		if afterUnlock != nil {
			afterUnlock()
		}
	}()

	keyStr := keyString(key)
	now := c.now()
	in.at = now

	// Credential-spray super-incident path. When one source IP brute-forces
	// many distinct mailboxes/accounts inside the merge window, collapse
	// the per-mailbox fan-out into a single credential_spray incident
	// keyed on RemoteIP. The detector returns sprayDecisionNone for
	// non-spray traffic so the legacy correlation continues unchanged.
	if c.spray != nil {
		decision, hits := c.spray.Decide(f)
		switch decision {
		case sprayDecisionOpen:
			sprayKey := Key{RemoteIP: src}
			id, created := c.promoteOrCreateSprayLocked(sprayKey, in, hits)
			c.spray.BindIncident(src, id)
			c.counters.sprayOpenedTotal.Add(1)
			if cb := c.maybeBlockSprayLocked(c.incidents[id], src, hits, now, "spray opened"); cb != nil {
				afterUnlock = cb
			}
			return id, created, nil
		case sprayDecisionSuppress:
			id := c.spray.IncidentForIP(src)
			inc, ok := c.incidents[id]
			if ok && incidentStatusActive(inc.Status) {
				// Fold the finding and apply the spray-specific escalation
				// before a single persist so the escalating finding does not
				// write the blob twice (mutate + escalate in one write).
				transition := c.mutateWithFindingLocked(inc, in)
				c.counters.findingsMergedTotal.Add(1)
				if hits >= c.spray.cfg.SeverityEscalateAt && inc.Severity < alert.Critical {
					from := inc.Severity
					inc.Severity = alert.Critical
					c.counters.severityChangedTotal.Add(1)
					inc.Actions = append(inc.Actions, IncidentAction{
						Time:    now,
						Action:  "incident_severity_changed",
						Result:  "ok",
						Details: from.String() + " -> CRITICAL: spray sustained " + strconv.Itoa(hits) + " mailboxes",
					})
					transition = true
				}
				c.persistAfterMergeLocked(inc, now, true, transition)
				// Re-evaluate the block gate on every merged finding. The
				// configured BlockAtSeverity may have been armed AFTER the
				// incident was opened or escalated, in which case the
				// transition-time hook already fired without effect; the
				// helper is idempotent via triggerSprayBlockLocked's
				// action-presence and in-flight guards so a no-op call is
				// harmless.
				if cb := c.maybeBlockSprayLocked(inc, src, hits, now, "spray ongoing"); cb != nil {
					afterUnlock = cb
				}
				c.counters.spraySuppressedTotal.Add(1)
				return id, false, nil
			}
			// Bound incident vanished (purged) or is no longer active
			// (operator resolved/dismissed). Clear the perIP binding so
			// subsequent findings don't keep falling into the same dead
			// lookup, then fall through to legacy so the finding still
			// produces an incident rather than silently disappearing.
			if id != "" {
				c.spray.UnbindIncident(id)
			}
		case sprayDecisionNone:
			if c.spray.cfg.DryRun && hits >= c.spray.cfg.DistinctMailboxes {
				c.counters.sprayDryRunTotal.Add(1)
			}
		}
	}

	if id, ok := c.byKey[keyStr]; ok {
		// A quiet interval must not erase an active incident's block ladder.
		// Only closing the incident ends that episode, including after restore.
		if inc := c.incidents[id]; inc != nil && (now.Sub(inc.UpdatedAt) <= incidentMergeWindow ||
			inc.AutoBlock.Count > 0 || inc.BlockRequest.IP != "" || c.blockCallLocked(inc) != nil) {
			c.mergeLocked(inc, in, true)
			delete(c.pending, keyStr)
			if cb := c.maybeBlockIncidentLocked(inc, now, "merge"); cb != nil {
				afterUnlock = cb
			}
			return id, false, nil
		}
		// Stale binding -- the incident is older than the merge window.
		// Drop the binding and fall through to create so a fresh incident
		// owns the key going forward.
		delete(c.byKey, keyStr)
	}

	// Retain pending evidence even when the next finding opens immediately.
	// Otherwise the incident can lose the only attestation of its address.
	if c.openThreshold > 1 {
		if pf, ok := c.pending[keyStr]; ok && now.Sub(pf.at) <= incidentMergeWindow {
			delete(c.pending, keyStr)
			id := c.createIncidentLocked(key, keyStr, pf)
			inc := c.incidents[id]
			// The second finding is what satisfied the open threshold, so it
			// is part of incident creation and must be durable even if it
			// lands inside the bookkeeping debounce window.
			c.mergeAndPersistLocked(inc, in, true)
			if cb := c.maybeBlockIncidentLocked(inc, now, "threshold promote"); cb != nil {
				afterUnlock = cb
			}
			return id, true, nil
		}
		if !opensIncidentImmediately(f) {
			c.pending[keyStr] = in
			return "", false, nil
		}
	}

	id := c.createIncidentLocked(key, keyStr, in)
	delete(c.pending, keyStr)
	if cb := c.maybeBlockIncidentLocked(c.incidents[id], now, "incident opened"); cb != nil {
		afterUnlock = cb
	}
	return id, true, nil
}

// promoteOrCreateSprayLocked opens the credential_spray incident for key.
// The first failures from an IP usually opened an ordinary per-IP incident
// under the same RemoteIP key before the spray threshold tripped; creating
// a second incident under that key stole the key index and left the earlier
// incident Open with nothing able to merge into or close it. An active
// incident already holding the key is promoted in place, keeping its
// findings and timeline. Caller must hold c.mu.
func (c *Correlator) promoteOrCreateSprayLocked(key Key, in incomingFinding, hits int) (string, bool) {
	now := in.at
	if existingID, ok := c.byKey[keyString(key)]; ok {
		if inc, live := c.incidents[existingID]; live && incidentStatusActive(inc.Status) {
			fromKind := inc.Kind
			inc.Kind = KindCredentialSpray
			if inc.Severity < alert.High {
				fromSeverity := inc.Severity
				inc.Severity = alert.High
				c.counters.severityChangedTotal.Add(1)
				inc.Actions = append(inc.Actions, IncidentAction{
					Time:    now,
					Action:  "incident_severity_changed",
					Result:  "ok",
					Details: fromSeverity.String() + " -> HIGH: promoted to credential spray",
				})
			}
			inc.Actions = append(inc.Actions, IncidentAction{
				Time:    now,
				Action:  "credential_spray_opened",
				Result:  "ok",
				Details: key.RemoteIP + " hit " + strconv.Itoa(hits) + " distinct mailboxes inside window; promoted from " + string(fromKind),
			})
			// A kind change must be durable, not left to the bookkeeping
			// debounce.
			c.mergeAndPersistLocked(inc, in, true)
			return existingID, false
		}
	}
	return c.createSprayIncidentLocked(key, in, hits), true
}

// createSprayIncidentLocked builds a credential_spray incident keyed on
// the source IP. Caller must hold c.mu. Severity is HIGH at trip and
// escalates to CRITICAL once the merge path observes
// SpraySuppressionConfig.SeverityEscalateAt distinct mailboxes.
func (c *Correlator) createSprayIncidentLocked(key Key, in incomingFinding, hits int) string {
	id := newIncidentID()
	sev, now := in.Severity, in.at
	if sev < alert.High {
		sev = alert.High
	}
	inc := &Incident{
		ID:             id,
		Kind:           KindCredentialSpray,
		Status:         StatusOpen,
		Severity:       sev,
		CorrelationKey: cloneKey(key),
		Findings:       []string{},
		Timeline:       []IncidentEvent{},
		Actions: []IncidentAction{{
			Time:    now,
			Action:  "credential_spray_opened",
			Result:  "ok",
			Details: key.RemoteIP + " hit " + strconv.Itoa(hits) + " distinct mailboxes inside window",
		}},
		CreatedAt: now,
		UpdatedAt: now,
	}
	c.incidents[id] = inc
	keyStr := keyString(key)
	c.byKey[keyStr] = id
	c.counters.createdTotal.Add(1)
	c.mergeLocked(inc, in, false)
	return id
}

// createIncidentLocked builds a new Incident, registers it in the maps,
// and seeds it with the given finding via mergeLocked. Caller must hold
// c.mu. mergeLocked is the single source of truth for Persist
// invocations, avoiding double-fire on create.
func (c *Correlator) createIncidentLocked(key Key, keyStr string, in incomingFinding) string {
	f, now := in.Finding, in.at
	id := newIncidentID()
	displayMailbox, displayDomain := displayMailboxDomain(f.Mailbox, f.Domain)
	if displayMailbox == "" && displayDomain == "" {
		displayMailbox, displayDomain = key.Mailbox, key.Domain
	}
	inc := &Incident{
		ID:             id,
		Kind:           ClassifyKind(f),
		Status:         StatusOpen,
		Severity:       f.Severity,
		Account:        key.Account,
		Domain:         displayDomain,
		Mailbox:        displayMailbox,
		CorrelationKey: cloneKey(key),
		Findings:       []string{},
		Timeline:       []IncidentEvent{},
		Actions:        []IncidentAction{},
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	c.incidents[id] = inc
	c.byKey[keyStr] = id
	c.counters.createdTotal.Add(1)
	c.mergeLocked(inc, in, false)
	return id
}

// PendingCount returns the number of findings currently held in the
// threshold-gate pending map. Exposed for metrics and tests.
func (c *Correlator) PendingCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

// PruneStalePending removes pending findings whose age relative to now
// exceeds the merge window. Returns the number pruned. Called by the
// daemon's retention loop so a host with sustained one-shot scanner
// traffic does not grow the pending map without bound.
func (c *Correlator) PruneStalePending(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := now.Add(-incidentMergeWindow)
	pruned := 0
	for k, pf := range c.pending {
		if pf.at.Before(cutoff) {
			delete(c.pending, k)
			pruned++
		}
	}
	return pruned
}

// PruneStaleSpray clears spray-detector state whose lastSeen is older
// than the merge window. Wired into the same retention sweep as
// PruneStalePending.
func (c *Correlator) PruneStaleSpray(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.spray.PruneStale(now)
}

// SprayTrackedIPs reports the count of source IPs currently held in
// the spray detector. Safe to call when the detector is disabled.
func (c *Correlator) SprayTrackedIPs() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.spray.TrackedIPs()
}

// OpenCount returns the number of incidents in Open or Contained
// status. Used by the csm_incidents_open gauge; computed at scrape
// time so the value never drifts from in-memory state.
func (c *Correlator) OpenCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, inc := range c.incidents {
		if inc.Status == StatusOpen || inc.Status == StatusContained {
			n++
		}
	}
	return n
}

// OpenCountsBySeverity returns Open and Contained incidents keyed by
// lowercase severity. Contained incidents still need operator attention,
// so they remain part of the dashboard's active-incident posture.
func (c *Correlator) OpenCountsBySeverity() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	counts := map[string]int{}
	for _, inc := range c.incidents {
		if inc.Status != StatusOpen && inc.Status != StatusContained {
			continue
		}
		switch inc.Severity {
		case alert.Critical:
			counts["critical"]++
		case alert.High:
			counts["high"]++
		default:
			counts["warning"]++
		}
	}
	return counts
}

// Get returns a snapshot of the incident by id.
func (c *Correlator) Get(id string) (Incident, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	inc, ok := c.incidents[id]
	if !ok {
		return Incident{}, false
	}
	return cloneIncident(*inc), true
}

// SnapshotPage returns a page of incidents matching status (empty
// string means all statuses), starting at offset, with at most limit
// items. The returned total is the number of records that match the
// filter regardless of the page bounds, so the caller can render an
// accurate "X of Y" header.
//
// limit <= 0 returns the rest of the filtered set after offset. The
// caller (web UI / phpanel) is expected to cap the page at a sane
// ceiling; this primitive only enforces correct slicing. Negative
// offset is clamped to zero.
//
// Items are deep-copied so callers may mutate the returned slice
// without affecting subsequent calls.
func (c *Correlator) SnapshotPage(status Status, offset, limit int) ([]Incident, int) {
	if status == "" {
		return c.SnapshotPageStatuses(nil, offset, limit)
	}
	return c.SnapshotPageStatuses([]Status{status}, offset, limit)
}

// SnapshotPageStatuses returns a page of incidents matching any status
// in statuses. An empty status list means all statuses. Sorting and
// slicing happen against internal pointers first; only the returned
// page is deep-copied.
func (c *Correlator) SnapshotPageStatuses(statuses []Status, offset, limit int) ([]Incident, int) {
	c.mu.Lock()
	defer c.mu.Unlock()

	statusSet := make(map[Status]struct{}, len(statuses))
	for _, st := range statuses {
		if st != "" {
			statusSet[st] = struct{}{}
		}
	}

	matched := make([]*Incident, 0, len(c.incidents))
	for _, inc := range c.incidents {
		if len(statusSet) > 0 {
			if _, ok := statusSet[inc.Status]; !ok {
				continue
			}
		}
		matched = append(matched, inc)
	}
	sortIncidentRefs(matched)

	total := len(matched)
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return []Incident{}, total
	}
	end := total
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}

	out := make([]Incident, 0, end-offset)
	for _, inc := range matched[offset:end] {
		out = append(out, cloneIncident(*inc))
	}
	return out, total
}

func sortIncidentRefs(refs []*Incident) {
	sort.Slice(refs, func(i, j int) bool {
		return incidentRefLess(refs[i], refs[j])
	})
}

func incidentRefLess(a, b *Incident) bool {
	if !a.UpdatedAt.Equal(b.UpdatedAt) {
		return a.UpdatedAt.After(b.UpdatedAt)
	}
	return a.ID > b.ID
}

// Snapshot returns every incident sorted by UpdatedAt descending. Safe
// for concurrent callers; produces a deep-copy slice so the API layer
// can serialize it without coordinating with mutators.
func (c *Correlator) Snapshot() []Incident {
	c.mu.Lock()
	defer c.mu.Unlock()
	refs := make([]*Incident, 0, len(c.incidents))
	for _, inc := range c.incidents {
		refs = append(refs, inc)
	}
	sortIncidentRefs(refs)

	out := make([]Incident, 0, len(refs))
	for _, inc := range refs {
		out = append(out, cloneIncident(*inc))
	}
	return out
}

// mergeLocked folds f into inc. merged=true means this is a join into
// an existing incident (bumps findings_merged_total); merged=false means
// the caller already created the incident and is using mergeLocked only
// to seed the first finding -- in that case the create path owns the
// "did a new incident appear" tally.
func (c *Correlator) mergeLocked(inc *Incident, in incomingFinding, merged bool) {
	c.mergeLockedWithPersistence(inc, in, merged, false)
}

func (c *Correlator) mergeAndPersistLocked(inc *Incident, in incomingFinding, merged bool) {
	c.mergeLockedWithPersistence(inc, in, merged, true)
}

func (c *Correlator) mergeLockedWithPersistence(inc *Incident, in incomingFinding, merged, forcePersist bool) {
	if merged {
		c.counters.findingsMergedTotal.Add(1)
	}
	transition := c.mutateWithFindingLocked(inc, in)
	c.persistAfterMergeLocked(inc, in.at, merged, transition || forcePersist)
}

// mutateWithFindingLocked folds f into inc and reports whether the fold caused
// a state-changing transition (kind, severity or address evidence). It does not
// persist: the caller decides synchronous vs debounced persistence via
// persistAfterMergeLocked. Splitting mutation from persistence lets the
// credential_spray path apply its own escalation before a single persist,
// avoiding a redundant second write.
func (c *Correlator) mutateWithFindingLocked(inc *Incident, in incomingFinding) (transition bool) {
	f, now := in.Finding, in.at
	// Re-classify before appending so timeline-aware compound rules
	// see the unchanged history; the new finding is passed in
	// explicitly so its Check participates in the compound check.
	priorKind := inc.Kind
	maybeReclassifyKind(inc, f)
	if inc.Kind != priorKind {
		inc.Actions = append(inc.Actions, IncidentAction{
			Time:    now,
			Action:  "incident_kind_changed",
			Result:  "ok",
			Details: string(priorKind) + " -> " + string(inc.Kind),
		})
		transition = true
	}
	inc.Findings = appendCappedFingerprint(inc.Findings, f.Fingerprint())
	ev := IncidentEvent{
		FindingID: alert.FindingID(f),
		Time:      f.Timestamp,
		Kind:      "finding",
		Check:     f.Check,
		Severity:  f.Severity.String(),
		Message:   f.Message,
	}
	if f.Process != nil {
		ev.PID = f.Process.PID
		ev.UID = f.Process.UID
		ev.Process = f.Process.Comm
	}
	if f.FilePath != "" {
		ev.Path = f.FilePath
	}
	if src := alert.AttackerAddress(f); src != "" {
		ev.RemoteIP = src
		ev.Producer = f.Observation.Producer
		if c.cfg.AddressEvidence != nil && c.cfg.AddressEvidence(f.Check, f.Severity) {
			// A mint refusal can still reach legacy. Its attestation ages
			// from the observation too, even without a prepared root.
			observed := cmp.Or(f.Observation.ObservedAt, f.Timestamp, now)
			if root := in.root; root != nil {
				_, refused := admission.ReasonOf(root.Err)
				ev.RootVerdict = rootVerdict{Checked: root.Check() != "" || refused, Cause: admission.CauseOf(root.Err), Attribution: f.Attribution}
				if ev.RootVerdict.Checked {
					ev.root = root
				}
				if root.Check() != "" {
					observed = root.ObservedAt()
				}
			}
			ev.freshUntil = observed.Add(admission.RootFreshness)
		}
		if (!inc.RemoteIPEvidence || inc.RemoteIPEvidenceFinding == "") && c.cfg.AddressEvidence != nil && inc.CorrelationKey != nil && c.eventAttests(ev) {
			if key := normalizeIncidentRemoteIP(inc.CorrelationKey.RemoteIP); key != "" && key == normalizeIncidentRemoteIP(src) {
				inc.rememberAddressEvidence(ev)
				transition = true
			}
		}
	}
	inc.Timeline = appendCappedTimeline(inc.Timeline, ev)
	if f.Severity > inc.Severity {
		from := inc.Severity
		inc.Severity = f.Severity
		c.counters.severityChangedTotal.Add(1)
		inc.Actions = append(inc.Actions, IncidentAction{
			Time:    now,
			Action:  "incident_severity_changed",
			Result:  "ok",
			Details: from.String() + " -> " + f.Severity.String(),
		})
		transition = true
	}
	inc.UpdatedAt = now
	return transition
}

// persistAfterMergeLocked persists a just-merged incident. Incident creation
// (merged==false) and synchronous merge writes persist immediately so a restart
// never loses an open/escalate/kind-change/threshold-promotion. A pure
// bookkeeping merge is debounced so a sustained-attack incident does not fsync
// its whole blob per finding.
func (c *Correlator) persistAfterMergeLocked(inc *Incident, now time.Time, merged, syncPersist bool) {
	if !merged || syncPersist {
		c.markPersistedLocked(inc.ID, now)
		c.persistLocked(*inc)
		return
	}
	c.persistDebouncedLocked(inc, now)
}

func (c *Correlator) markPersistedLocked(id string, at time.Time) {
	c.lastPersistAt[id] = at
}

// persistDebouncedLocked writes inc only when at least incidentPersistDebounce
// has elapsed since its last merge-path store write; otherwise the update stays
// in memory (durable state is still captured by the next transition or close).
// Caller holds c.mu.
func (c *Correlator) persistDebouncedLocked(inc *Incident, now time.Time) {
	if last, ok := c.lastPersistAt[inc.ID]; ok && now.Sub(last) < incidentPersistDebounce {
		if c.cfg.Persist != nil {
			c.persistence.deferWrite(inc.ID)
		}
		return
	}
	c.markPersistedLocked(inc.ID, now)
	c.persistLocked(*inc)
}

// FlushPendingPersists writes incidents whose latest bookkeeping-only merge was
// skipped by the debounce window. It is intentionally cheap when no incidents
// are dirty and is used by shutdown hooks before the store closes.
func (c *Correlator) FlushPendingPersists() int {
	var persist []*queuedPersist
	c.mu.Lock()
	now := c.now()
	for _, id := range c.persistence.deferredIDs() {
		inc, ok := c.incidents[id]
		if !ok {
			c.persistence.discardDeferred(id)
			delete(c.lastPersistAt, id)
			continue
		}
		c.markPersistedLocked(id, now)
		if req, ok := c.queuePersistLocked(*inc); ok {
			persist = append(persist, req)
		}
	}
	c.mu.Unlock()

	c.runQueuedPersists(persist)
	return len(persist)
}

// appendCappedFingerprint appends fp to fps and trims to
// maxIncidentFindings via first-half + last-half retention when the
// cap is crossed. Keeps the original opening signals plus the most
// recent traffic, dropping the middle.
func appendCappedFingerprint(fps []string, fp string) []string {
	fps = append(fps, fp)
	if len(fps) <= maxIncidentFindings {
		return fps
	}

	real := make([]string, 0, len(fps))
	elided := 0
	for _, existing := range fps {
		if n, ok := fingerprintTruncationCount(existing); ok {
			elided += n
			continue
		}
		real = append(real, existing)
	}
	if len(real) <= maxIncidentFindings {
		return fingerprintsWithTruncationMarker(real, elided)
	}

	half := maxIncidentFindings / 2
	tailLen := maxIncidentFindings - half
	elided += len(real) - half - tailLen
	head := append([]string(nil), real[:half]...)
	tail := append([]string(nil), real[len(real)-tailLen:]...)
	gap := []string{formatFingerprintTruncation(elided)}
	return append(append(head, gap...), tail...)
}

// appendCappedTimeline behaves the same as appendCappedFingerprint
// for the operator-visible IncidentEvent slice; the truncation marker
// is rendered as a synthetic "truncated" event so the UI can show a
// "X events elided" row.
func appendCappedTimeline(events []IncidentEvent, ev IncidentEvent) []IncidentEvent {
	events = append(events, ev)
	if len(events) <= maxIncidentTimeline {
		return events
	}

	real := make([]IncidentEvent, 0, len(events))
	elided := 0
	var markerTime time.Time
	for _, existing := range events {
		if n, ok := timelineTruncationCount(existing); ok {
			elided += n
			if markerTime.IsZero() || existing.Time.Before(markerTime) {
				markerTime = existing.Time
			}
			continue
		}
		real = append(real, existing)
	}
	if len(real) <= maxIncidentTimeline {
		return timelineWithTruncationMarker(real, elided, markerTime)
	}

	half := maxIncidentTimeline / 2
	tailLen := maxIncidentTimeline - half
	if markerTime.IsZero() {
		markerTime = real[half].Time
	}
	elided += len(real) - half - tailLen
	head := append([]IncidentEvent(nil), real[:half]...)
	tail := append([]IncidentEvent(nil), real[len(real)-tailLen:]...)
	gap := []IncidentEvent{timelineTruncationMarker(elided, markerTime)}
	return append(append(head, gap...), tail...)
}

func fingerprintsWithTruncationMarker(fps []string, elided int) []string {
	if elided == 0 {
		return fps
	}
	half := len(fps) / 2
	out := make([]string, 0, len(fps)+1)
	out = append(out, fps[:half]...)
	out = append(out, formatFingerprintTruncation(elided))
	out = append(out, fps[half:]...)
	return out
}

func fingerprintTruncationCount(fp string) (int, bool) {
	if !strings.HasPrefix(fp, incidentFingerprintTruncatedMark) {
		return 0, false
	}
	rest := strings.TrimPrefix(fp, incidentFingerprintTruncatedMark)
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return 1, true
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil || n < 1 {
		return 1, true
	}
	return n, true
}

func formatFingerprintTruncation(count int) string {
	return incidentFingerprintTruncatedMark + strconv.Itoa(count) + " findings elided"
}

func timelineWithTruncationMarker(events []IncidentEvent, elided int, markerTime time.Time) []IncidentEvent {
	if elided == 0 {
		return events
	}
	if markerTime.IsZero() && len(events) > 0 {
		markerTime = events[len(events)/2].Time
	}
	half := len(events) / 2
	out := make([]IncidentEvent, 0, len(events)+1)
	out = append(out, events[:half]...)
	out = append(out, timelineTruncationMarker(elided, markerTime))
	out = append(out, events[half:]...)
	return out
}

func timelineTruncationCount(ev IncidentEvent) (int, bool) {
	if ev.Kind != incidentTimelineTruncatedKind {
		return 0, false
	}
	fields := strings.Fields(ev.Message)
	if len(fields) == 0 {
		return 1, true
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil || n < 1 {
		return 1, true
	}
	return n, true
}

func timelineTruncationMarker(count int, at time.Time) IncidentEvent {
	return IncidentEvent{
		Time:    at,
		Kind:    incidentTimelineTruncatedKind,
		Message: strconv.Itoa(count) + " events elided to cap incident size",
	}
}

// persistLocked invokes the Persist callback while temporarily releasing
// the correlator mutex so a re-entrant Persist that reads Correlator
// state does not deadlock. The caller MUST already hold c.mu; the
// deferred re-Lock keeps the "mu held on return" contract that
// mergeLocked's callers rely on.
func (c *Correlator) persistLocked(snap Incident) {
	req, ok := c.queuePersistLocked(snap)
	if !ok {
		return
	}
	c.mu.Unlock()
	defer c.mu.Lock()
	c.runQueuedPersist(req)
}

// RecordOperatorBlock notes on the incident that an operator blocked its
// address from the incident view, and settles the automatic escalation ladder
// to match: the hand-off has no business re-requesting a block for an address
// the operator just blocked. A zero ttl is a permanent block, which the ladder
// records as never lapsing.
func (c *Correlator) RecordOperatorBlock(id, ip string, ttl time.Duration) error {
	save, err := c.QueueOperatorBlock(id, ip, ttl)
	if save != nil {
		save()
	}
	return err
}

// QueueOperatorBlock settles the incident now and reserves the snapshot's
// place in persistence order. The caller must run a non-nil save exactly
// once after releasing its operator lock. Later writes wait for this one.
func (c *Correlator) QueueOperatorBlock(id, ip string, ttl time.Duration) (save func(), err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	inc, ok := c.incidents[id]
	if !ok {
		return nil, ErrIncidentNotFound
	}
	ip = normalizeIncidentRemoteIP(ip)
	if ip == "" || ip != incidentBlockCandidate(inc) {
		return nil, errors.New("incident: blocked address does not match incident source")
	}
	now := c.now()
	if incidentStatusActive(inc.Status) {
		count := inc.AutoBlock.Count
		// Refreshing an existing block is not a recurrence after expiry.
		if inc.AutoBlock.lapsed(now) {
			count++
		}
		c.resetAutoBlockLocked(inc)
		inc.AutoBlock = AutoBlockState{Count: count, LastAt: now}
		if ttl > 0 {
			inc.AutoBlock.ExpiresAt = now.Add(ttl)
		}
	} else {
		// A closed record now carries an operator decision and must keep
		// that decision for the operator retention window.
		inc.UpdatedAt = now
		inc.ClosedAt = now
		inc.ClosedBy = "operator"
	}
	inc.Actions = append(inc.Actions, IncidentAction{
		Time:    now,
		Action:  "operator_block",
		Result:  "ok",
		Details: ip + " blocked by operator " + blockDurationLabel(ttl),
	})
	c.markPersistedLocked(id, now)
	if req, ok := c.queuePersistLocked(*inc); ok {
		return func() { c.runQueuedPersist(req) }, nil
	}
	return nil, nil
}

// resetAutoBlockLocked ends the ladder and invalidates any callback still
// running for this episode without releasing its concurrency guard early.
func (c *Correlator) resetAutoBlockLocked(inc *Incident) {
	inc.AutoBlock = AutoBlockState{}
	inc.clearBlockRequests()
	if _, ok := c.pendingSprayBlocks[inc.ID]; ok {
		c.pendingSprayBlocks[inc.ID] = nil
	}
	if _, ok := c.pendingIncidentBlocks[inc.ID]; ok {
		c.pendingIncidentBlocks[inc.ID] = nil
	}
}

// SetStatus transitions an incident's status. On Resolved/Dismissed
// the incident is unbound from the active byKey index so future
// findings for the same correlation key start a fresh incident.
// Returns ErrIncidentNotFound if id is unknown.
func (c *Correlator) SetStatus(id string, status Status, details string) error {
	if !validStatus(status) {
		return fmt.Errorf("incident: invalid status %q", status)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	inc, ok := c.incidents[id]
	if !ok {
		return ErrIncidentNotFound
	}
	if inc.Status == status && (incidentStatusActive(status) || inc.ClosedBy == "operator") {
		return nil
	}
	now := c.now()
	from := inc.Status
	inc.Status = status
	inc.UpdatedAt = now
	inc.Actions = append(inc.Actions, IncidentAction{
		Time:    now,
		Action:  "incident_status_changed",
		Result:  "ok",
		Details: string(from) + " -> " + string(status) + ": " + details,
	})
	c.counters.statusChangedTotal.Add(1)
	if status == StatusResolved || status == StatusDismissed {
		// SetStatus is an operator decision, including confirmation or
		// dismissal of a record the daemon already closed.
		inc.ClosedAt = now
		inc.ClosedBy = "operator"
		// Closing ends the episode. A later recurrence is new activity and
		// starts at the bottom of the escalation ladder, rather than jumping
		// to a 30-day block off the back of a long-closed incident.
		c.resetAutoBlockLocked(inc)
		c.unbindLocked(id)
		if c.spray != nil {
			c.spray.UnbindIncident(id)
		}
	} else {
		// Reverting from resolved/dismissed back to open or contained
		// clears the close attribution so future closes attribute correctly.
		inc.ClosedAt = time.Time{}
		inc.ClosedBy = ""
		c.bindLocked(inc)
	}
	c.markPersistedLocked(id, now)
	c.persistLocked(*inc)
	return nil
}

// CloseStale auto-resolves Open / Contained incidents whose UpdatedAt is
// older than the per-kind threshold in `idleThresholds`. Kinds absent
// from the map are never closed (the caller decides which kinds expire).
// dryRun=true counts decisions without mutating state, so an operator
// can validate thresholds before flipping the live switch. Returns
// (closed, dryRun, total-scanned).
//
// Closing unbinds both the incident key and any spray detector state,
// so future findings are evaluated as new activity instead of merging
// into the closed incident.
func (c *Correlator) CloseStale(now time.Time, idleThresholds map[Kind]time.Duration, dryRun bool) (closed, dryRunCount, scanned int) {
	closed, dryRunCount, scanned, _ = c.CloseStaleLimited(now, idleThresholds, dryRun, 0)
	return closed, dryRunCount, scanned
}

// CloseStaleLimited is CloseStale with a per-call cap on the number of
// incidents it resolves. limit <= 0 means unbounded (the CloseStale
// behaviour). When the cap is hit, more=true signals the caller that
// stale incidents remain so it can schedule a prompt follow-up sweep
// instead of waiting the full auto-close interval. Bounding the work
// keeps a large post-restart backlog from holding c.mu and bursting
// thousands of bbolt persists in a single tick. The cap applies only to
// live closes; a dry-run pass always scans the full set so its counters
// stay accurate.
func (c *Correlator) CloseStaleLimited(now time.Time, idleThresholds map[Kind]time.Duration, dryRun bool, limit int) (closed, dryRunCount, scanned int, more bool) {
	if len(idleThresholds) == 0 {
		return 0, 0, 0, false
	}
	var persist []*queuedPersist
	c.mu.Lock()
	for id, inc := range c.incidents {
		if inc.Status != StatusOpen && inc.Status != StatusContained {
			continue
		}
		threshold, ok := idleThresholds[inc.Kind]
		if !ok || threshold <= 0 {
			continue
		}
		idle := now.Sub(inc.UpdatedAt)
		if idle <= threshold {
			continue
		}
		if !dryRun && limit > 0 && closed >= limit {
			more = true
			break
		}
		scanned++
		if dryRun {
			c.counters.autoCloseDryRunTotal.Add(1)
			dryRunCount++
			continue
		}
		from := inc.Status
		inc.Status = StatusResolved
		inc.UpdatedAt = now
		inc.ClosedAt = now
		inc.ClosedBy = "auto:stale"
		c.resetAutoBlockLocked(inc)
		inc.Actions = append(inc.Actions, IncidentAction{
			Time:    now,
			Action:  "incident_auto_closed",
			Result:  "ok",
			Details: string(from) + " -> resolved: stale " + idle.Truncate(time.Second).String(),
		})
		c.counters.statusChangedTotal.Add(1)
		c.counters.autoClosedTotal.Add(1)
		c.unbindLocked(id)
		if c.spray != nil {
			c.spray.UnbindIncident(id)
		}
		c.markPersistedLocked(id, now)
		if req, ok := c.queuePersistLocked(*inc); ok {
			persist = append(persist, req)
		}
		closed++
	}
	c.mu.Unlock()

	c.runQueuedPersists(persist)
	return closed, dryRunCount, scanned, more
}

// closeIncidentLocked force-resolves an active incident with the given
// attribution. Caller holds c.mu and must queue/run the persist of *inc.
func (c *Correlator) closeIncidentLocked(inc *Incident, id string, now time.Time, by, detail string) {
	c.resetAutoBlockLocked(inc)
	from := inc.Status
	inc.Status = StatusResolved
	inc.UpdatedAt = now
	inc.ClosedAt = now
	inc.ClosedBy = by
	inc.Actions = append(inc.Actions, IncidentAction{
		Time:    now,
		Action:  "incident_auto_closed",
		Result:  "ok",
		Details: string(from) + " -> resolved: " + detail,
	})
	c.counters.statusChangedTotal.Add(1)
	c.counters.autoClosedTotal.Add(1)
	c.unbindLocked(id)
	if c.spray != nil {
		c.spray.UnbindIncident(id)
	}
	c.markPersistedLocked(id, now)
}

// CloseStaleByAge is a kind-agnostic safety cap. It force-closes any Open or
// Contained incident whose UpdatedAt is older than maxAge, independent of the
// operator's per-kind auto-close thresholds. Without it, disabling auto-close
// (or omitting a kind from the threshold map) lets active incidents accumulate
// without bound in memory and bbolt on a host under sustained attack. limit
// bounds closures per call (0 = unbounded); more reports a remaining backlog.
func (c *Correlator) CloseStaleByAge(now time.Time, maxAge time.Duration, limit int) (closed int, more bool) {
	if maxAge <= 0 {
		return 0, false
	}
	var persist []*queuedPersist
	c.mu.Lock()
	for id, inc := range c.incidents {
		if inc.Status != StatusOpen && inc.Status != StatusContained {
			continue
		}
		if now.Sub(inc.UpdatedAt) <= maxAge {
			continue
		}
		if limit > 0 && closed >= limit {
			more = true
			break
		}
		c.closeIncidentLocked(inc, id, now, "auto:age_cap", "stale age cap "+maxAge.Truncate(time.Second).String())
		if req, ok := c.queuePersistLocked(*inc); ok {
			persist = append(persist, req)
		}
		closed++
	}
	c.mu.Unlock()
	c.runQueuedPersists(persist)
	return closed, more
}

// EnforceActiveCap bounds how many Open/Contained incidents are held in
// memory. When the active count exceeds maxActive it force-closes the oldest
// (by UpdatedAt) until the count is back at maxActive or the per-call limit is
// reached. This protects against a flood of distinct incidents arriving within
// the age-cap window. maxActive <= 0 disables the cap; limit <= 0 is
// unbounded. more reports that incidents remained over the cap after limit.
func (c *Correlator) EnforceActiveCap(now time.Time, maxActive, limit int) (closed int, more bool) {
	if maxActive <= 0 {
		return 0, false
	}
	c.mu.Lock()
	type activeRef struct {
		id      string
		updated time.Time
	}
	var active []activeRef
	for id, inc := range c.incidents {
		if inc.Status == StatusOpen || inc.Status == StatusContained {
			active = append(active, activeRef{id: id, updated: inc.UpdatedAt})
		}
	}
	if len(active) <= maxActive {
		c.mu.Unlock()
		return 0, false
	}
	sort.Slice(active, func(i, j int) bool { return active[i].updated.Before(active[j].updated) })

	overflow := len(active) - maxActive
	var persist []*queuedPersist
	for _, a := range active {
		if overflow <= 0 {
			break
		}
		if limit > 0 && closed >= limit {
			more = true
			break
		}
		inc := c.incidents[a.id]
		if inc == nil || (inc.Status != StatusOpen && inc.Status != StatusContained) {
			continue
		}
		c.closeIncidentLocked(inc, a.id, now, "auto:active_cap", "active incident cap "+strconv.Itoa(maxActive))
		if req, ok := c.queuePersistLocked(*inc); ok {
			persist = append(persist, req)
		}
		closed++
		overflow--
	}
	c.mu.Unlock()
	c.runQueuedPersists(persist)
	return closed, more
}

// validStatus reports whether s is one of the four incident statuses.
// Guards SetStatus against arbitrary strings reaching the persisted
// timeline; control-socket and webui handlers also reject early but
// the correlator owns the type and must not trust callers.
func validStatus(s Status) bool {
	switch s {
	case StatusOpen, StatusContained, StatusResolved, StatusDismissed:
		return true
	}
	return false
}

func incidentStatusActive(s Status) bool {
	return s == StatusOpen || s == StatusContained
}

// IncrementCompactedTotal bumps the compaction counter by n. Called
// from the daemon-side retention scheduler after store.CompactIncidents
// removes records. Negative inputs are ignored so a buggy caller cannot
// underflow the monotonic counter.
func (c *Correlator) IncrementCompactedTotal(n int) {
	if n < 0 {
		return
	}
	c.counters.compactedTotal.Add(uint64(n))
}

// PruneClosedOlderThan removes resolved/dismissed incidents older than
// retention from the in-memory map. Store compaction removes the durable
// records; this keeps API/control snapshots from serving stale incidents
// until the next daemon restart.
func (c *Correlator) PruneClosedOlderThan(now time.Time, retention ClosedRetention) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	pruned := 0
	var prunedIDs []string
	prunedSet := make(map[string]struct{})
	for id, inc := range c.incidents {
		if !retention.Expired(*inc, now) {
			continue
		}
		delete(c.incidents, id)
		delete(c.lastPersistAt, id)
		c.persistence.discardDeferred(id)
		prunedSet[id] = struct{}{}
		if c.spray != nil {
			prunedIDs = append(prunedIDs, id)
		}
		pruned++
	}
	// Walk the active index once. Scanning it for each expired record
	// stalls all incident activity during a large retention backlog.
	for key, id := range c.byKey {
		if _, ok := prunedSet[id]; ok {
			delete(c.byKey, key)
		}
	}
	if c.spray != nil {
		c.spray.UnbindIncidents(prunedIDs)
	}
	return pruned
}

// Restore re-hydrates correlator state from a list previously loaded
// from the store. Open and Contained incidents are bound to the
// byKey index so a finding arriving inside the merge window joins the
// existing incident; Resolved/Dismissed incidents are loaded into the
// id map only (Get still returns them) but do NOT claim their key, so
// future findings for the same key start a fresh incident.
func (c *Correlator) Restore(incidents []Incident) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Several active incidents can share a key and the last one bound wins, so
	// the newest goes last: it owned the key before the restart.
	incidents = slices.Clone(incidents)
	slices.SortStableFunc(incidents, func(a, b Incident) int { return a.UpdatedAt.Compare(b.UpdatedAt) })
	for i := range incidents {
		inc := incidents[i]
		inc.EarlierBlockRequests = slices.Clone(inc.EarlierBlockRequests)
		// An in-memory snapshot can carry another correlator's roots.
		// Disk snapshots have none and need no extra timeline allocation.
		if slices.ContainsFunc(inc.Timeline, func(ev IncidentEvent) bool { return !ev.freshUntil.IsZero() }) {
			inc.Timeline = slices.Clone(inc.Timeline)
			for j := range inc.Timeline {
				inc.Timeline[j].root = nil
				if c.cfg.Root != nil {
					inc.Timeline[j].freshUntil = time.Time{}
				}
			}
		}
		// Recheck stored authority against the current policy before a
		// merge can trim the source event.
		c.restoreAddressEvidence(&inc)
		c.incidents[inc.ID] = &inc
		delete(c.lastPersistAt, inc.ID)
		c.persistence.discardDeferred(inc.ID)
		if inc.Status != StatusOpen && inc.Status != StatusContained {
			continue
		}
		c.bindLocked(&inc)
		// credential_spray super-incidents persist in bbolt but the spray
		// detector's perIP map is in-memory only. Without this rehydration
		// step a daemon restart while an attacker is mid-spray causes the
		// detector to re-trip and open a duplicate super-incident even
		// though the original is still active.
		if c.spray != nil && inc.Kind == KindCredentialSpray && inc.CorrelationKey != nil {
			ip := inc.CorrelationKey.RemoteIP
			if ip != "" {
				c.spray.Rehydrate(ip, inc.ID, inc.UpdatedAt)
			}
		}
	}
}

func (c *Correlator) bindLocked(inc *Incident) {
	key, ok := incidentKey(*inc)
	if !ok {
		return
	}
	c.byKey[keyString(key)] = inc.ID
}

func (c *Correlator) unbindLocked(id string) {
	// Scan-and-delete by value rather than rebuilding the key: incidents
	// can be keyed by account, domain, mailbox, process, remote IP, or a
	// combination. byKey only holds active incidents so the scan is bounded.
	for k, v := range c.byKey {
		if v == id {
			delete(c.byKey, k)
		}
	}
}

func incidentKey(inc Incident) (Key, bool) {
	if inc.CorrelationKey != nil && !inc.CorrelationKey.IsEmpty() {
		return canonicalizeKey(*inc.CorrelationKey), true
	}
	key := Key{Account: inc.Account, Domain: inc.Domain, Mailbox: inc.Mailbox}
	key = canonicalizeKey(key)
	if key.IsEmpty() {
		return Key{}, false
	}
	return key, true
}

func cloneIncident(in Incident) Incident {
	out := in
	out.EarlierBlockRequests = slices.Clone(in.EarlierBlockRequests)
	out.Findings = append([]string(nil), in.Findings...)
	out.Timeline = append([]IncidentEvent(nil), in.Timeline...)
	out.Actions = append([]IncidentAction(nil), in.Actions...)
	if in.CorrelationKey != nil {
		key := *in.CorrelationKey
		out.CorrelationKey = &key
	}
	return out
}

func cloneKey(k Key) *Key {
	if k.IsEmpty() {
		return nil
	}
	key := k
	return &key
}

// keyString serializes a Key into a stable string for the byKey map.
// All fields selected by KeyFor must be encoded so distinct findings
// (e.g. different PID-only processes or different remote IPs) do not
// collapse to the same bucket and falsely merge.
func keyString(k Key) string {
	return fmt.Sprintf("%d:%s|%d:%s|%d:%s|%d:%s|%d|%d|%d:%s",
		len(k.Host), k.Host,
		len(k.Account), k.Account,
		len(k.Mailbox), k.Mailbox,
		len(k.Domain), k.Domain,
		k.UID,
		k.PID,
		len(k.RemoteIP), k.RemoteIP,
	)
}

func opensIncidentImmediately(f alert.Finding) bool {
	if f.Severity >= alert.Critical {
		return true
	}
	// A copy-forward is graded Warning when its owner cannot be distinguished
	// from an attacker by rule shape alone. It still needs first-hit incident
	// review; otherwise lowering alert severity silently removes the existing
	// mailbox-takeover correlation path.
	if f.Check == "email_filter_exfil" {
		return true
	}
	// Reputation severity describes the observed surface, not confidence in
	// the threat-intel match. Preserve the pre-grading first-hit incident path.
	if f.Check == "ip_reputation" {
		return true
	}
	return f.Severity >= alert.High && ClassifyKind(f) == KindHostIntegrityRisk
}

func newIncidentID() string {
	var buf [6]byte
	_, _ = rand.Read(buf[:])
	return "inc_" + hex.EncodeToString(buf[:])
}

// maybeBlockSprayLocked is the single decision point for the
// credential_spray firewall hand-off. Unlike a transition-only hook,
// this runs on every spray decision (open, merge, escalate) so an
// operator who arms BlockAtSeverity AFTER an incident has already
// reached the configured severity still gets a block on the next
// matching finding. Idempotency is provided by
// triggerSprayBlockLocked's action-presence and in-flight guards, so
// calling this helper repeatedly against the same incident emits one
// live firewall call at a time.
//
// Returns the callback that the caller must invoke after releasing
// c.mu (matches the existing sprayDecisionOpen contract), or nil when
// no block is owed.
func (c *Correlator) maybeBlockSprayLocked(inc *Incident, ip string, hits int, now time.Time, reason string) func() {
	if inc == nil || c.spray == nil || c.cfg.OnSprayBlock == nil {
		return nil
	}
	if !incidentStatusActive(inc.Status) {
		return nil
	}
	if !c.sprayBlockAllowed() {
		return nil
	}
	// Like every incident block, the address needs a finding with address
	// evidence; raw failures that only count mailboxes never block.
	if target := normalizeIncidentRemoteIP(ip); target == "" || !c.blockAddressAttested(inc, target) {
		return nil
	}
	switch strings.ToLower(c.spray.cfg.BlockAtSeverity) {
	case "high":
		if inc.Severity < alert.High {
			return nil
		}
	case "critical":
		if inc.Severity < alert.Critical {
			return nil
		}
	default:
		return nil
	}
	return c.triggerSprayBlockLocked(inc, ip, hits, now, reason)
}

func (c *Correlator) sprayBlockAllowed() bool {
	return c.cfg.CanSprayBlock == nil || c.cfg.CanSprayBlock()
}

// maybeBlockIncidentLocked is the decision point for the generic
// incident-driven firewall hand-off. Runs on every create / merge so
// an operator who arms AutoBlock AFTER an incident has already crossed
// the gate still gets a block on the next finding. Idempotent via the
// action-presence and in-flight guards in triggerIncidentBlockLocked.
//
// Skips credential_spray incidents -- the dedicated spray hand-off owns
// those so we avoid double-firing.
//
// Returns the callback that the caller must invoke after releasing
// c.mu, or nil when no block is owed.
func (c *Correlator) maybeBlockIncidentLocked(inc *Incident, now time.Time, why string) func() {
	if inc == nil || c.cfg.OnIncidentBlock == nil || !c.cfg.AutoBlock.Enabled {
		return nil
	}
	if !incidentStatusActive(inc.Status) {
		return nil
	}
	if inc.Kind == KindCredentialSpray {
		return nil
	}
	if c.sprayOwnsIncident(inc) {
		return nil
	}
	if !c.incidentBlockAllowed() {
		return nil
	}
	ip := incidentBlockCandidate(inc)
	if ip == "" || !c.blockAddressAttested(inc, ip) {
		return nil
	}
	if len(c.cfg.AutoBlock.Kinds) > 0 && !c.cfg.AutoBlock.Kinds[inc.Kind] {
		return nil
	}
	switch strings.ToLower(c.cfg.AutoBlock.BlockAtSeverity) {
	case "high":
		if inc.Severity < alert.High {
			return nil
		}
	case "critical":
		if inc.Severity < alert.Critical {
			return nil
		}
	default:
		return nil
	}
	return c.triggerIncidentBlockLocked(inc, ip, now, why)
}

func (c *Correlator) incidentBlockAllowed() bool {
	return c.cfg.CanIncidentBlock == nil || c.cfg.CanIncidentBlock()
}

// triggerIncidentBlockLocked is the per-incident emit point for the
// generic auto-block path. It marks the incident as in-flight, returns
// the deferred callback, then appends "incident_block_requested" only
// when the callback reports a live block or a pending one applies.
// Dry-run attempts are intentionally not latched so a later finding can
// retry after the operator disables dry-run.
func (c *Correlator) triggerIncidentBlockLocked(inc *Incident, ip string, now time.Time, why string) func() {
	if inc == nil || c.cfg.OnIncidentBlock == nil {
		return nil
	}
	reason := "incident " + string(inc.Kind) + " " + inc.Severity.String() + " (" + why + ")"
	return c.requestBlockLocked(inc, ip, now, c.pendingIncidentBlocks, c.cfg.AutoBlock.BlockExpiry,
		reason, "incident_block_requested", c.cfg.OnIncidentBlock)
}

// requestBlockLocked marks inc as having a block in flight in pending and
// returns the callback that asks onBlock for it, or nil when the previous
// block has not lapsed, a request is in flight or was just left to admission,
// or the attestation is no longer fresh. Caller holds c.mu and invokes the
// callback after unlocking. action is appended and the ladder moves only for
// a live block: a declined attempt can retry on a later finding once the
// in-flight marker is cleared, and a pending one waits for BlocksApplied.
func (c *Correlator) requestBlockLocked(inc *Incident, ip string, now time.Time, pending map[string]*blockCall, expiry time.Duration, reason, action string, onBlock func(ip, reason string, ttl time.Duration, findingID string, root PreparedRoot) BlockAnswer) func() {
	if !inc.AutoBlock.lapsed(now) || inc.BlockRequest.held(now) {
		return nil
	}
	if _, ok := c.pendingIncidentBlocks[inc.ID]; ok {
		return nil
	}
	if _, ok := c.pendingSprayBlocks[inc.ID]; ok {
		return nil
	}
	// A restored attestation has no root from this process, and admission
	// refuses an expired one. Wait for a fresh one: no request and no
	// latch, so the next finding retries.
	findingID, root, until := c.attesting(inc, ip)
	if !now.Before(until) {
		return nil
	}
	call := &blockCall{inc: inc}
	pending[inc.ID] = call
	prior := inc.AutoBlock
	incidentID := inc.ID
	attempt := inc.AutoBlock.Count + 1
	if attempt > 1 {
		reason += "; block " + strconv.Itoa(attempt) + " after the previous one lapsed"
	}
	request := BlockRequest{IP: normalizeIncidentRemoteIP(ip), Action: action}
	if root.Check() != "" {
		request.Root = root.ID()
	}
	valid := func() bool {
		return pending[incidentID] == call && c.incidents[incidentID] == inc &&
			incidentStatusActive(inc.Status) && inc.AutoBlock == prior
	}
	return func() {
		answer := BlockDeclined
		// Release the slot even on panic. Only an accepted hand-off can
		// publish its request or consume a result that arrived early.
		defer func() {
			c.mu.Lock()
			current := valid()
			delete(pending, incidentID)
			var save *queuedPersist
			if current {
				save = c.finishBlockLocked(inc, call, answer)
			}
			c.mu.Unlock()
			if save != nil {
				c.saveBlocks([]*queuedPersist{save})
			}
		}()
		c.mu.Lock()
		// Persistence drops the lock and can outlast the remaining freshness.
		request.At = c.now()
		if !valid() || !request.At.Before(until) {
			c.mu.Unlock()
			return
		}
		// Standing, like evidence freshness, can change during persistence.
		rung := attempt
		if c.cfg.CustomerStanding != nil && c.cfg.CustomerStanding(request.IP) {
			rung = 1
		}
		if rung == 1 && c.cfg.CurrentBlockExpiry != nil {
			expiry = c.cfg.CurrentBlockExpiry()
		}
		request.TTL = blockTTLForAttempt(rung, expiry)
		request.Details = ip + " " + reason + " " + blockDurationLabel(request.TTL)
		call.request = request
		c.mu.Unlock()
		root.OnCustomerExpiry = func(ttl time.Duration) { call.customerTTL.Store(int64(ttl)) }
		answer = onBlock(ip, reason, request.TTL, findingID, root)
	}
}

// blockAddressAttested reports whether a finding whose address is attacker
// evidence named ip. The correlation key's address keeps that across
// timeline trimming; any other candidate exists only while the timeline is
// whole, so its events decide.
func (c *Correlator) blockAddressAttested(inc *Incident, ip string) bool {
	// Without a gate nothing attests an address: fail closed.
	if c.cfg.AddressEvidence == nil {
		return false
	}
	if c.rememberedAddressEvidence(inc, ip) {
		return true
	}
	for _, ev := range inc.Timeline {
		if ev.Kind == "finding" && normalizeIncidentRemoteIP(ev.RemoteIP) == ip && c.eventAttests(ev) {
			return true
		}
	}
	return false
}

func (inc *Incident) rememberAddressEvidence(ev IncidentEvent) {
	inc.RemoteIPEvidence = true
	inc.RemoteIPEvidenceFinding = ev.FindingID
	inc.RemoteIPEvidenceCheck = ev.Check
	inc.RemoteIPEvidenceSeverity = ev.Severity
	inc.RemoteIPEvidenceProducer = ev.Producer
	inc.RemoteIPVerdict = ev.RootVerdict
	inc.evidenceUntil = ev.freshUntil
}

// rememberedAddressEvidence rechecks authority kept beyond timeline
// trimming. An old bit without its attesting policy identity is no proof.
func (c *Correlator) rememberedAddressEvidence(inc *Incident, ip string) bool {
	if !inc.RemoteIPEvidence || inc.RemoteIPEvidenceCheck == "" || c.cfg.AddressEvidence == nil || inc.CorrelationKey == nil || normalizeIncidentRemoteIP(inc.CorrelationKey.RemoteIP) != ip {
		return false
	}
	return c.eventAttests(IncidentEvent{
		Check: inc.RemoteIPEvidenceCheck, Severity: inc.RemoteIPEvidenceSeverity,
		Producer: inc.RemoteIPEvidenceProducer, RootVerdict: inc.RemoteIPVerdict,
	})
}

// restoreAddressEvidence migrates verifiable old proof from a retained
// event. Missing or retired proof cannot authorize a new block; installed
// blocks and the escalation ladder remain untouched.
func (c *Correlator) restoreAddressEvidence(inc *Incident) {
	if inc.CorrelationKey != nil {
		ip := normalizeIncidentRemoteIP(inc.CorrelationKey.RemoteIP)
		if ip != "" && c.rememberedAddressEvidence(inc, ip) {
			if inc.RemoteIPEvidenceFinding == "" {
				for i := len(inc.Timeline) - 1; i >= 0; i-- {
					ev := inc.Timeline[i]
					if ev.Kind == "finding" && ev.FindingID != "" && normalizeIncidentRemoteIP(ev.RemoteIP) == ip && c.eventAttests(ev) {
						inc.rememberAddressEvidence(ev)
						break
					}
				}
			}
			return
		}
	}
	inc.RemoteIPEvidence = false
	inc.RemoteIPEvidenceFinding = ""
	inc.RemoteIPEvidenceCheck = ""
	inc.RemoteIPEvidenceSeverity = ""
	inc.RemoteIPEvidenceProducer = ""
	inc.RemoteIPVerdict = rootVerdict{}
	inc.evidenceUntil = time.Time{}
	if c.cfg.AddressEvidence == nil || inc.CorrelationKey == nil {
		return
	}
	ip := normalizeIncidentRemoteIP(inc.CorrelationKey.RemoteIP)
	if ip == "" {
		return
	}
	for i := len(inc.Timeline) - 1; i >= 0; i-- {
		ev := inc.Timeline[i]
		if ev.Kind == "finding" && normalizeIncidentRemoteIP(ev.RemoteIP) == ip && c.eventAttests(ev) {
			inc.rememberAddressEvidence(ev)
			return
		}
	}
}

// eventAttests reports whether a timeline finding is address evidence.
// It runs only behind a non-nil gate.
func (c *Correlator) eventAttests(ev IncidentEvent) bool {
	sev, ok := parseSeverity(ev.Severity)
	if ev.Severity == "" {
		// Older events lack severity. They can attest checks with no
		// severity floor, but cannot establish a Critical-only signal.
		sev, ok = alert.Warning, true
	}
	// A syslog file line names no one who connected, whether its refusal
	// is still in memory or only its producer survived a restore.
	if ev.RootVerdict.Cause == admission.CauseWritableLog {
		return false
	}
	if c.cfg.UnverifiedAddress != nil && c.cfg.UnverifiedAddress(ev.Check, ev.Producer) {
		return false
	}
	return ok && c.cfg.AddressEvidence(ev.Check, sev)
}

// attesting names the finding a block of ip rests on and the admission root
// kept for it: the newest timeline finding with address evidence for it,
// or the recorded attribution verdict once the minted evidence is gone.
// A root provider needs an event seen in this process. Without one,
// use the stored finding time, or the incident start after trimming.
func (c *Correlator) attesting(inc *Incident, ip string) (findingID string, root PreparedRoot, until time.Time) {
	ip = normalizeIncidentRemoteIP(ip)
	if ip == "" {
		return "", PreparedRoot{}, time.Time{}
	}
	for i := len(inc.Timeline) - 1; i >= 0; i-- {
		ev := inc.Timeline[i]
		if ev.Kind == "finding" && ev.FindingID != "" && normalizeIncidentRemoteIP(ev.RemoteIP) == ip && c.eventAttests(ev) {
			if ev.root == nil {
				if c.cfg.Root == nil && ev.freshUntil.IsZero() {
					ev.freshUntil = cmp.Or(ev.Time, inc.CreatedAt).Add(admission.RootFreshness)
				}
				return ev.FindingID, ev.RootVerdict.recalled(ev.Check, ev.Severity, ev.Producer), ev.freshUntil
			}
			root = *ev.root
			root.Finding.Attribution = ev.RootVerdict.Attribution
			root.Finding.Observation.Producer = ev.Producer
			return ev.FindingID, root, ev.freshUntil
		}
	}
	if inc.RemoteIPEvidence && inc.CorrelationKey != nil && normalizeIncidentRemoteIP(inc.CorrelationKey.RemoteIP) == ip {
		if c.cfg.Root == nil {
			until = cmp.Or(inc.evidenceUntil, inc.CreatedAt.Add(admission.RootFreshness))
		}
		return inc.RemoteIPEvidenceFinding, inc.RemoteIPVerdict.recalled(inc.RemoteIPEvidenceCheck, inc.RemoteIPEvidenceSeverity, inc.RemoteIPEvidenceProducer), until
	}
	return "", rootVerdict{}.recalled("", "", ""), time.Time{}
}

func incidentBlockCandidate(inc *Incident) string {
	if inc == nil {
		return ""
	}
	if inc.CorrelationKey != nil {
		if ip := normalizeIncidentRemoteIP(inc.CorrelationKey.RemoteIP); ip != "" {
			return ip
		}
	}
	var candidate string
	for _, ev := range inc.Timeline {
		if ev.Kind == incidentTimelineTruncatedKind {
			return ""
		}
		ip := normalizeIncidentRemoteIP(ev.RemoteIP)
		if ip == "" {
			continue
		}
		if candidate == "" {
			candidate = ip
			continue
		}
		if candidate != ip {
			return ""
		}
	}
	return candidate
}

func (c *Correlator) sprayOwnsIncident(inc *Incident) bool {
	if c == nil || c.spray == nil || inc == nil {
		return false
	}
	owned := false
	for _, ev := range inc.Timeline {
		if ev.RemoteIP == "" {
			continue
		}
		if !c.spray.cfg.PerCheck[ev.Check] {
			return false
		}
		owned = true
	}
	return owned
}

func normalizeIncidentRemoteIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	ip := net.ParseIP(raw)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// blockDurationLabel renders a block's lifetime for the incident action so an
// operator reading the timeline can see the ladder escalating.
func blockDurationLabel(ttl time.Duration) string {
	if ttl <= 0 {
		return "(permanent)"
	}
	return "(" + ttl.String() + ")"
}

func hasIncidentAction(actions []IncidentAction, action string) bool {
	for _, a := range actions {
		if a.Action == action {
			return true
		}
	}
	return false
}

// triggerSprayBlockLocked invokes the operator-supplied OnSprayBlock
// callback at most once while a spray block is already in flight and
// appends an audit action only when the callback reports the firewall
// actually applied the block. Caller holds c.mu. The returned callback
// must be invoked after unlocking. Idempotent after success; declined
// callbacks can retry on a later finding after the in-flight marker is
// cleared.
func (c *Correlator) triggerSprayBlockLocked(inc *Incident, ip string, hits int, now time.Time, why string) func() {
	if inc == nil || c.cfg.OnSprayBlock == nil {
		return nil
	}
	reason := "credential_spray: " + strconv.Itoa(hits) + " distinct mailboxes (" + why + ")"
	return c.requestBlockLocked(inc, ip, now, c.pendingSprayBlocks, c.spray.cfg.BlockExpiry,
		reason, "credential_spray_block_requested", c.cfg.OnSprayBlock)
}
