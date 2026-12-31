package firewall

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
)

// Phases of a journaled action. Planned and unknown are open: the outcome
// still has to be read back from the saved rows.
const (
	JournalPlanned    = "planned"
	JournalApplied    = "applied"
	JournalFailed     = "failed"
	JournalUnknown    = "unknown"
	JournalSuperseded = "superseded"
)

var (
	ErrJournalUnavailable = errors.New("firewall action journal unavailable")
	ErrActionUndone       = errors.New("firewall action is already undone")
	ErrActionStale        = errors.New("the firewall changed since this action")
)

// Journal records the firewall changes the admission ledger does not. It
// explains what happened to them; the saved rows alone decide what is blocked.
type Journal interface {
	BeginFirewallAction(JournalRecord) error
	// A send can use less time than requested. Pass nil when settling
	// an open action without a fresh timeout from the kernel batch.
	FinishFirewallAction(id, phase, detail string, at time.Time, appliedTTL *time.Duration) (JournalRecord, error)
	// AckFirewallAudit marks the audit of that version delivered.
	AckFirewallAudit(id string, version uint64) error
	FirewallActionRecord(id string) (JournalRecord, error)
	OpenFirewallActions() ([]JournalRecord, error)
	UndeliveredFirewallActions() ([]JournalRecord, error)
	// LaterFirewallActions lists what was recorded after action id.
	LaterFirewallActions(id string) ([]JournalRecord, error)
}

// JournalRows are the saved rows one action touches.
type JournalRows struct {
	Blocked     []BlockedEntry   `json:"blocked,omitempty"`
	BlockedNet  []SubnetEntry    `json:"blocked_nets,omitempty"`
	Allowed     []AllowedEntry   `json:"allowed,omitempty"`
	PortAllowed []PortAllowEntry `json:"port_allowed,omitempty"`
}

func (r JournalRows) state() FirewallState {
	return FirewallState{Blocked: r.Blocked, BlockedNet: r.BlockedNet, Allowed: r.Allowed, PortAllowed: r.PortAllowed}
}

// JournalSummary stands for the block list of a flush or a ruleset apply,
// whose rows are too many to keep in one record.
type JournalSummary struct {
	Count  int    `json:"count"`
	Digest string `json:"digest"`
	// AllExpiredAt is zero if expiry alone cannot empty the list.
	AllExpiredAt time.Time `json:"all_expired_at,omitzero"`
}

// JournalRecord is one action: its intent, then its outcome.
type JournalRecord struct {
	Request ActionRequest `json:"request"`
	// The action log keeps the spelling supplied to a forced block.
	AuditTarget string `json:"audit_target,omitempty"`
	// A block can lose time before its send. A subnet can inherit a
	// longer or permanent lifetime. Zero means permanent, nil means unchanged.
	AppliedTTL *time.Duration `json:"applied_ttl,omitempty"`
	// Evicted is the address whose block made room for this one.
	Evicted      string          `json:"evicted,omitempty"`
	Before       JournalRows     `json:"before"`
	After        JournalRows     `json:"after"`
	Summary      *JournalSummary `json:"summary,omitempty"`
	Phase        string          `json:"phase"`
	Detail       string          `json:"detail,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	Version      uint64          `json:"version"`
	AuditPending bool            `json:"audit_pending,omitempty"`
	// RowsLost records that startup had no evidence for this open action.
	// The empty rows it saved must not count as evidence on a later start.
	RowsLost bool `json:"rows_lost,omitempty"`
	// UndoneBy names the applied action that undid this one.
	UndoneBy string `json:"undone_by,omitempty"`
}

// ReleasedAddresses names the addresses an applied undo unblocked or
// allowed. A redo can release the evicted address while blocking the target.
func (r JournalRecord) ReleasedAddresses() []string {
	var released []string
	add := func(ip string) {
		if !slices.Contains(released, ip) && !slices.ContainsFunc(r.After.Blocked, func(row BlockedEntry) bool { return row.IP == ip }) {
			released = append(released, ip)
		}
	}
	for _, row := range r.Before.Blocked {
		add(row.IP)
	}
	if r.Request.Operation == "allow" || r.Request.Operation == "temp_allow" {
		add(r.Request.Target)
	}
	return released
}

// PendingAudit collects over one request the changes that are live while
// their audit record is still due. Such a change must not be repeated or
// reported as failed.
type PendingAudit bool

// Settle returns the error of a change that did not happen, nil otherwise.
func (p *PendingAudit) Settle(err error) error {
	if errors.Is(err, ErrActionAuditPending) {
		*p = true
		return nil
	}
	return err
}

// journalOp tells a public method whether its change was journaled: the
// journal then writes both audit records, once the outcome is saved.
type journalOp struct {
	record      *JournalRecord
	auditTarget string
	appliedTTL  *time.Duration
	undo        *undoEvidence
}

// Only the rows still live when the undo was planned must survive the
// intent write. The raw journal can also include rows awaiting cleanup.
type undoEvidence struct {
	revision  uint64
	cur, want JournalRows
}

func (op *journalOp) done() bool { return op != nil && op.record != nil }

// JournalSettlement is what the saved rows said about each open action
// before a start or restart changed them.
type JournalSettlement struct {
	verdicts map[string]journalVerdict // by action ID
	// If we could not list the open IDs, keep the original image only
	// until the first successful listing. Startup can move these rows.
	raw *journalSnapshot
	// Until we can list the actions a successful Apply replaced, keep
	// later intents separate. They need live proof or the next Apply.
	later map[string]JournalRecord
}

type journalVerdict struct{ phase, detail string }

type journalSnapshot struct {
	state            FirewallState
	now, lease, wall time.Time
	unreadable       bool
	missing          bool // no state file: no proof for or against an undo
}

// targets names what one action touches, for finding an open action on it.
func (r ActionRequest) targets(evicted string) []string {
	switch r.Operation {
	case "configure_port_allow", "remove_port_allow":
		return []string{"port " + journalPortTarget(r.Target)}
	case "block_subnet", "unblock_subnet":
		return []string{"range " + journalSubnet(r.Target)}
	}
	if evicted != "" {
		return []string{journalAddress(r.Target), journalAddress(evicted)}
	}
	return []string{journalAddress(r.Target)}
}

// Open reports whether the outcome is still to be settled.
func (r JournalRecord) Open() bool { return r.Phase == JournalPlanned || r.Phase == JournalUnknown }

func newJournalRecord(req ActionRequest, evicted string, before, after FirewallState, at time.Time) JournalRecord {
	r := JournalRecord{Request: req, Evicted: evicted, Phase: JournalPlanned, CreatedAt: at, UpdatedAt: at, Version: 1}
	if summarized(req.Operation) {
		r.Summary = summarizeBlocks(before.Blocked)
		return r
	}
	r.Before, r.After = journalRows(before, req, evicted), journalRows(after, req, evicted)
	return r
}

func summarized(operation string) bool {
	return operation == "flush" || rulesetAction(operation)
}

func allowAction(operation string) bool {
	return operation == "allow" || operation == "temp_allow" || operation == "remove_allow"
}

func rulesetAction(operation string) bool {
	return operation == "apply" || operation == "restore_ruleset"
}

func summarizeBlocks(rows []BlockedEntry) *JournalSummary {
	summary := &JournalSummary{Count: len(rows)}
	// Sort fixed-size digests so long reasons do not need a second copy
	// of the entire block list during a flush.
	digests := make([][sha256.Size]byte, len(rows))
	var line []byte
	var permanent bool
	for i, row := range rows {
		// Match SameBlockedEntry, including ownership and held timestamps.
		line = fmt.Appendf(line[:0], "%q %q %q %q %t %t %t %s %s %s %s",
			journalAddress(row.IP), row.Reason, row.Source, row.ActionID, row.Unverified, row.Automatic, row.LoginSpray,
			row.BlockedAt.UTC(), row.ExpiresAt.UTC(), row.Held.At.UTC(), row.Held.Until.UTC())
		digests[i] = sha256.Sum256(line)
		if row.ExpiresAt.IsZero() {
			permanent = true
		} else if row.ExpiresAt.After(summary.AllExpiredAt) {
			summary.AllExpiredAt = row.ExpiresAt.UTC()
		}
	}
	if permanent {
		summary.AllExpiredAt = time.Time{}
	}
	slices.SortFunc(digests, func(a, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
	sum := sha256.New()
	for i := range digests {
		_, _ = sum.Write(digests[i][:])
	}
	summary.Digest = hex.EncodeToString(sum.Sum(nil))
	return summary
}

// journalAddress gives every spelling of one address the same text.
func journalAddress(ip string) string {
	if parsed := net.ParseIP(ip); parsed != nil {
		return parsed.String()
	}
	return ip
}

func journalSubnet(cidr string) string {
	if _, network, err := net.ParseCIDR(cidr); err == nil {
		return network.String()
	}
	return cidr
}

// journalPortTarget does the same for an "address:port/protocol" target.
func journalPortTarget(target string) string {
	if i := strings.LastIndexByte(target, ':'); i >= 0 {
		ip := target[:i]
		if strings.HasPrefix(ip, "[") && strings.HasSuffix(ip, "]") {
			ip = ip[1 : len(ip)-1]
		}
		return journalAddress(ip) + target[i:]
	}
	return target
}

// journalRows picks the rows req can change, with canonical addresses.
func journalRows(state FirewallState, req ActionRequest, evicted string) JournalRows {
	var out JournalRows
	switch req.Operation {
	case "configure_port_allow", "remove_port_allow":
		target := journalPortTarget(req.Target)
		for _, row := range state.PortAllowed {
			row.IP = journalAddress(row.IP)
			if fmt.Sprintf("%s:%d/%s", row.IP, row.Port, row.Proto) == target {
				out.PortAllowed = append(out.PortAllowed, row)
			}
		}
		return out
	case "block_subnet", "unblock_subnet":
		target := journalSubnet(req.Target)
		for _, row := range state.BlockedNet {
			row.CIDR = journalSubnet(row.CIDR)
			if row.CIDR == target {
				out.BlockedNet = append(out.BlockedNet, row)
			}
		}
		return out
	}
	target := journalAddress(req.Target)
	undo := req.UndoOf != "" // it can swap a block for an allow
	if req.Operation != "remove_allow" || undo {
		if evicted != "" {
			evicted = journalAddress(evicted)
		}
		for _, row := range state.Blocked {
			row.IP = journalAddress(row.IP)
			if row.IP == target || evicted != "" && row.IP == evicted {
				out.Blocked = append(out.Blocked, row)
			}
		}
	}
	if undo || allowAction(req.Operation) {
		for _, row := range state.Allowed {
			row.IP = journalAddress(row.IP)
			if row.IP == target {
				out.Allowed = append(out.Allowed, row)
			}
		}
	}
	return out
}

// unexpired keeps the rows expiry cannot explain away. Address blocks and
// admission ranges run on the lease clock. Operator ranges follow the engine
// clock, and allows have wall deadlines. Only report an expiry when certain:
// a held deadline can still move forward at startup.
func (r JournalRows) unexpired(lease, ranges, allows time.Time) (JournalRows, bool) {
	var expired bool
	r.Blocked = slices.DeleteFunc(slices.Clone(r.Blocked), func(row BlockedEntry) bool {
		over := !row.ExpiresAt.IsZero() && !row.ExpiresAt.After(lease)
		expired = expired || over && row.Held.At.IsZero()
		return over
	})
	r.BlockedNet = slices.DeleteFunc(slices.Clone(r.BlockedNet), func(row SubnetEntry) bool {
		over := row.expired(ranges, lease)
		expired = expired || over && row.Held.At.IsZero()
		return over
	})
	r.Allowed = slices.DeleteFunc(slices.Clone(r.Allowed), func(row AllowedEntry) bool {
		over := !row.ExpiresAt.IsZero() && !row.ExpiresAt.After(allows)
		expired = expired || over
		return over
	})
	return r, expired
}

// same compares the rows in any order.
func (r JournalRows) same(o JournalRows) bool {
	return len(r.Blocked) == len(o.Blocked) && len(r.BlockedNet) == len(o.BlockedNet) &&
		len(r.Allowed) == len(o.Allowed) && len(r.PortAllowed) == len(o.PortAllowed) && r.contains(o)
}

func (r JournalRows) contains(o JournalRows) bool {
	return containsRows(r.Blocked, o.Blocked, SameBlockedEntry) &&
		containsRows(r.BlockedNet, o.BlockedNet, sameSubnetEntry) &&
		containsRows(r.Allowed, o.Allowed, sameAllowedEntry) &&
		containsRows(r.PortAllowed, o.PortAllowed, func(a, b PortAllowEntry) bool { return a == b })
}

func sameAllowedEntry(a, b AllowedEntry) bool {
	return a.IP == b.IP && a.Reason == b.Reason && a.Source == b.Source && a.Port == b.Port && a.ExpiresAt.Equal(b.ExpiresAt)
}

func sameSubnetEntry(a, b SubnetEntry) bool {
	return a.CIDR == b.CIDR && a.Reason == b.Reason && a.Source == b.Source && a.Automatic == b.Automatic &&
		a.ActionID == b.ActionID && a.Unverified == b.Unverified && a.BlockedAt.Equal(b.BlockedAt) &&
		a.ExpiresAt.Equal(b.ExpiresAt) && a.Held.At.Equal(b.Held.At) && a.Held.Until.Equal(b.Held.Until)
}

func containsRows[T any](all, want []T, same func(T, T) bool) bool {
	if len(want) > len(all) {
		return false
	}
	left := slices.Clone(all)
	for _, row := range want {
		i := slices.IndexFunc(left, func(other T) bool { return same(row, other) })
		if i < 0 {
			return false
		}
		left = slices.Delete(left, i, i+1)
	}
	return true
}

// unchanged reports whether the saved rows are still those from before.
func (r JournalRecord) unchanged(state FirewallState) bool {
	switch {
	case r.Request.Operation == "flush":
		return *summarizeBlocks(state.Blocked) == *r.Summary
	case summarized(r.Request.Operation):
		return true // an apply does not change the rows
	}
	return journalRows(state, r.Request, r.Evicted).same(r.Before)
}

// audit renders the outcome for the action log and the firewall's own audit
// file, which lists only changes that were made.
func (r JournalRecord) audit() ([]actionlog.Record, []AuditEntry) {
	req := r.Request
	action := req.Operation
	switch action {
	case "configure_port_allow":
		action = "allow_port"
	case "promote":
		action = "permblock"
	case "restore_ruleset":
		return nil, nil // the rollback writes its own record
	}
	source, target, ttl := req.Source, req.Target, req.TTL
	if r.AuditTarget != "" {
		target = r.AuditTarget
	}
	if action == "block_subnet" && r.Phase == JournalApplied && r.AppliedTTL != nil {
		ttl = *r.AppliedTTL
	}
	if action == "permblock" && r.Phase != JournalApplied {
		source = InferProvenance(action, req.Reason)
	}
	// Only an explicit whitelist request identifies a Web UI operator.
	// The same source can also be inferred from a free-text reason.
	if (action == "allow" || action == "temp_allow") && source == SourceWhitelist && req.Actor == string(actionlog.WebUI) {
		source = SourceWebUI
	}
	rec := firewallRecord(action, target, req.Reason, source, ttl)
	switch {
	case action == "apply":
		rec.Reason = ""
	case action == "block" && req.Automatic:
		rec.Op = "respond.block_ip"
	case action == "block":
		rec.Op = "operate.manual_firewall"
	}
	rec.Timestamp = r.UpdatedAt
	rec.FindingID, rec.IncidentID, rec.UndoOf = req.FindingID, req.IncidentID, req.UndoOf
	rec.ActionID, rec.ActionVersion = req.ID, r.Version
	if r.Phase != JournalApplied {
		rec.Result, rec.Error = actionlog.Failed, r.Detail
		if action == "flush" || action == "remove_allow" {
			rec.Reason = "" // these reasons describe the successful removal
		}
	}
	entry := AuditEntry{Timestamp: r.UpdatedAt, Action: action, IP: req.Target, Reason: req.Reason, Source: req.Source}
	if action == "block" {
		entry.Source = req.blockEntrySource()
	}
	if action == "block" || action == "permblock" {
		// Only the firewall audit reports time left at the kernel send.
		// The action log keeps the duration the caller requested.
		if r.AppliedTTL != nil {
			ttl = *r.AppliedTTL
		}
		ttl = ttl.Truncate(time.Millisecond)
	}
	if ttl > 0 {
		entry.Duration = ttl.String()
	}
	records, entries := []actionlog.Record{rec}, []AuditEntry{entry}
	if action == "lift" {
		records = nil // the caller of a lift writes its own record
	}
	if r.Phase != JournalApplied || action == "apply" {
		return records, nil
	}
	if i := slices.IndexFunc(r.Before.Blocked, func(row BlockedEntry) bool { return r.Evicted != "" && row.IP == journalAddress(r.Evicted) }); i >= 0 {
		row := r.Before.Blocked[i]
		evict := firewallRecord("evict_temp", row.IP, evictTempReason, SourceSystem, 0)
		evict.Timestamp, evict.ActionID, evict.ActionVersion, evict.UndoOf = r.UpdatedAt, req.ID, r.Version, req.UndoOf
		records = append([]actionlog.Record{evict}, records...)
		entries = append([]AuditEntry{{Timestamp: r.UpdatedAt, Action: "evict_temp", IP: row.IP, Reason: evictTempReason, Source: SourceSystem}}, entries...)
	}
	return records, entries
}

const (
	journalChanged   = "the saved rows changed after this action"
	journalAmbiguous = "expiry alone could explain the saved rows"
	journalUnchanged = "interrupted before the saved rows changed"
	journalReplaced  = "a later apply replaced the ruleset"
)

func (r JournalRecord) flushVerdict(saved *JournalSummary, lease time.Time) (phase, detail string) {
	switch {
	case saved.Count == 0:
		if until := r.Summary.AllExpiredAt; !until.IsZero() && !until.After(lease) {
			return JournalSuperseded, journalAmbiguous
		}
		return JournalApplied, "the saved block list is empty"
	case *saved == *r.Summary:
		return JournalFailed, journalUnchanged
	}
	return JournalSuperseded, journalChanged
}

// verdict reads the outcome of an open action from the saved rows, which
// the kernel is known to match. Rows that match neither side were changed
// later and stand as they are.
func (r JournalRecord) verdict(state FirewallState, blocks, allows time.Time) (phase, detail string) {
	switch {
	case r.Request.Operation == "flush" && r.Summary != nil:
		return r.flushVerdict(summarizeBlocks(state.Blocked), blocks)
	case summarized(r.Request.Operation):
		return JournalSuperseded, journalReplaced
	}
	saved := journalRows(state, r.Request, r.Evicted)
	// Cleanup can remove any expired row, but cannot add one. Even an
	// exact match for After can also be Before with a timed row removed.
	liveAfter, expired := r.After.unexpired(blocks, allows, allows)
	liveBefore, _ := r.Before.unexpired(blocks, allows, allows)
	after := r.After.contains(saved) && saved.contains(liveAfter)
	before := r.Before.contains(saved) && saved.contains(liveBefore)
	switch {
	case after && before:
		if r.Before.same(r.After) {
			return JournalApplied, "no change was needed"
		}
		return JournalSuperseded, journalAmbiguous
	case after:
		if expired {
			return JournalApplied, "the change was saved and some rows have since expired"
		}
		return JournalApplied, "the saved rows hold the change"
	case before:
		return JournalFailed, journalUnchanged
	}
	return JournalSuperseded, journalChanged
}
