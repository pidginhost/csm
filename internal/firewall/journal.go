package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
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
)

// Journal records the firewall changes the admission ledger does not. It
// explains what happened to them; state.json alone decides what is blocked.
type Journal interface {
	BeginFirewallAction(JournalRecord) error
	FinishFirewallAction(id, phase, detail string, at time.Time) (JournalRecord, error)
	// AckFirewallAudit marks the audit of that version delivered.
	AckFirewallAudit(id string, version uint64) error
	FirewallActionRecord(id string) (JournalRecord, error)
	OpenFirewallActions() ([]JournalRecord, error)
	UndeliveredFirewallActions() ([]JournalRecord, error)
}

// JournalRows are the saved rows one action touches.
type JournalRows struct {
	Blocked     []BlockedEntry   `json:"blocked,omitempty"`
	BlockedNet  []SubnetEntry    `json:"blocked_nets,omitempty"`
	Allowed     []AllowedEntry   `json:"allowed,omitempty"`
	PortAllowed []PortAllowEntry `json:"port_allowed,omitempty"`
}

// JournalSummary stands for the block list of a flush or a ruleset apply,
// whose rows are too many to keep in one record.
type JournalSummary struct {
	Count  int    `json:"count"`
	Digest string `json:"digest"`
}

// JournalRecord is one action: its intent, then its outcome.
type JournalRecord struct {
	Request ActionRequest `json:"request"`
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
	// UndoneBy names the action that undid this one, or is doing so now.
	UndoneBy string `json:"undone_by,omitempty"`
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
	return operation == "flush" || operation == "apply" || operation == "restore_ruleset"
}

func summarizeBlocks(rows []BlockedEntry) *JournalSummary {
	lines := make([]string, len(rows))
	for i, row := range rows {
		lines[i] = fmt.Sprintf("%s %d %d", journalAddress(row.IP), row.BlockedAt.UnixNano(), row.ExpiresAt.UnixNano())
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return &JournalSummary{Count: len(rows), Digest: hex.EncodeToString(sum[:])}
}

// journalAddress gives every spelling of one address the same text.
func journalAddress(ip string) string {
	if parsed := net.ParseIP(ip); parsed != nil {
		return parsed.String()
	}
	return ip
}

// journalPortTarget does the same for an "address:port/protocol" target.
func journalPortTarget(target string) string {
	if i := strings.LastIndexByte(target, ':'); i >= 0 {
		return journalAddress(target[:i]) + target[i:]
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
		for _, row := range state.BlockedNet {
			if row.CIDR == req.Target {
				out.BlockedNet = append(out.BlockedNet, row)
			}
		}
		return out
	}
	target := journalAddress(req.Target)
	if req.Operation != "remove_allow" {
		if evicted != "" {
			evicted = journalAddress(evicted)
		}
		for _, row := range state.Blocked {
			row.IP = journalAddress(row.IP)
			if row.IP == target || row.IP == evicted {
				out.Blocked = append(out.Blocked, row)
			}
		}
	}
	switch req.Operation {
	case "allow", "temp_allow", "remove_allow":
		for _, row := range state.Allowed {
			row.IP = journalAddress(row.IP)
			if row.IP == target {
				out.Allowed = append(out.Allowed, row)
			}
		}
	}
	return out
}

// unexpired drops the timed rows that ended. Blocks run on the lease clock
// and allows on the wall clock.
func (r JournalRows) unexpired(blocks, allows time.Time) JournalRows {
	over := func(until, now time.Time) bool { return !until.IsZero() && !until.After(now) }
	r.Blocked = slices.DeleteFunc(slices.Clone(r.Blocked), func(row BlockedEntry) bool { return over(row.ExpiresAt, blocks) })
	r.BlockedNet = slices.DeleteFunc(slices.Clone(r.BlockedNet), func(row SubnetEntry) bool { return over(row.ExpiresAt, blocks) })
	r.Allowed = slices.DeleteFunc(slices.Clone(r.Allowed), func(row AllowedEntry) bool { return over(row.ExpiresAt, allows) })
	return r
}

// same compares the rows in any order.
func (r JournalRows) same(o JournalRows) bool {
	return sameRowSet(r.Blocked, o.Blocked, SameBlockedEntry) &&
		sameRowSet(r.BlockedNet, o.BlockedNet, sameSubnetEntry) &&
		sameRowSet(r.Allowed, o.Allowed, func(a, b AllowedEntry) bool {
			return a.IP == b.IP && a.Reason == b.Reason && a.Source == b.Source && a.Port == b.Port && a.ExpiresAt.Equal(b.ExpiresAt)
		}) &&
		sameRowSet(r.PortAllowed, o.PortAllowed, func(a, b PortAllowEntry) bool { return a == b })
}

func sameSubnetEntry(a, b SubnetEntry) bool {
	return a.CIDR == b.CIDR && a.Reason == b.Reason && a.Source == b.Source && a.Automatic == b.Automatic &&
		a.ActionID == b.ActionID && a.Unverified == b.Unverified && a.BlockedAt.Equal(b.BlockedAt) &&
		a.ExpiresAt.Equal(b.ExpiresAt) && a.Held.At.Equal(b.Held.At) && a.Held.Until.Equal(b.Held.Until)
}

func sameRowSet[T any](a, b []T, same func(T, T) bool) bool {
	if len(a) != len(b) {
		return false
	}
	left := slices.Clone(b)
	for _, row := range a {
		i := slices.IndexFunc(left, func(other T) bool { return same(row, other) })
		if i < 0 {
			return false
		}
		left = slices.Delete(left, i, i+1)
	}
	return true
}

// verdict reads the outcome of an open action from the saved rows, which
// the kernel is known to match. Rows that match neither side were changed
// later and stand as they are.
func (r JournalRecord) verdict(state FirewallState, blocks, allows time.Time) (phase, detail string) {
	const changed = "the saved rows changed after this action"
	switch {
	case r.Request.Operation == "flush" && r.Summary != nil:
		switch {
		case len(state.Blocked) == 0:
			return JournalApplied, "the saved block list is empty"
		case *summarizeBlocks(state.Blocked) == *r.Summary:
			return JournalFailed, "interrupted before the saved rows changed"
		}
		return JournalSuperseded, changed
	case summarized(r.Request.Operation):
		return JournalSuperseded, "a later apply replaced the ruleset"
	}
	saved := journalRows(state, r.Request, r.Evicted)
	if r.Before.same(r.After) && saved.same(r.After) {
		return JournalApplied, "no change was needed"
	}
	if saved.same(r.After) {
		return JournalApplied, "the saved rows hold the change"
	}
	live := saved.unexpired(blocks, allows)
	ended := live.same(r.After.unexpired(blocks, allows))
	before := saved.same(r.Before) || live.same(r.Before.unexpired(blocks, allows))
	switch {
	case ended && before:
		return JournalSuperseded, "the rows expired before the outcome was read"
	case ended:
		return JournalApplied, "the change was saved and has expired since"
	case before:
		return JournalFailed, "interrupted before the saved rows changed"
	}
	return JournalSuperseded, changed
}
