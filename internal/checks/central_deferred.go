package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/firewall"
)

// Only changes observed while the inventory is unreadable go here. The tracker
// has older strict readers, so its rows cannot carry the recovery information.
const deferredClaimsFile = "central_blocks.pending.json"

type deferredOwner struct {
	Block   centralBlock `json:"block"`
	Central bool         `json:"central"`
}

type deferredRequest struct {
	IP           string          `json:"ip"`
	ActionID     string          `json:"action_id,omitempty"`
	BlockedAt    time.Time       `json:"blocked_at,omitzero"`
	ExpiresAt    time.Time       `json:"expires_at"`
	Claim        localBlockClaim `json:"claim"`
	EngineReason string          `json:"engine_reason,omitempty"`
}

type deferredClaims struct {
	dirty    bool
	Owners   map[string]deferredOwner `json:"owners,omitempty"`
	Requests []deferredRequest        `json:"requests,omitempty"`
}

func (cb *centralBlocks) recordOwner(ip string, b centralBlock, central bool) {
	if cb.unread == nil {
		if central {
			cb.put(ip, b)
		} else {
			cb.drop(ip)
		}
		return
	}
	d := &cb.deferred
	if d.Owners == nil {
		d.Owners = make(map[string]deferredOwner)
	}
	if !d.Owners[ip].Block.BlockedAt.After(b.BlockedAt) {
		d.dirty = true
		d.Owners[ip] = deferredOwner{Block: b, Central: central}
	}
}

func (r deferredRequest) valid() bool {
	return r.IP != "" && normalizeBlockIP(r.IP) == r.IP && !r.Claim.At.IsZero() &&
		!r.ExpiresAt.IsZero() && (r.ActionID != "" || !r.BlockedAt.IsZero())
}

func (d *deferredClaims) request(r deferredRequest) {
	if !r.valid() {
		return
	}
	for i, old := range d.Requests {
		if old.IP == r.IP && old.ActionID == r.ActionID && old.BlockedAt.Equal(r.BlockedAt) &&
			old.ExpiresAt.Equal(r.ExpiresAt) && old.Claim.EngineStart.Equal(r.Claim.EngineStart) {
			// A second sighting can rule out extension of the original
			// claim, but must never add another strike.
			if r.Claim.Customer && !old.Claim.Customer {
				d.Requests[i].Claim.Customer = true
				d.dirty = true
			}
			return
		}
	}
	d.Requests = append(d.Requests, r)
	d.dirty = true
}

func (d *deferredClaims) claimLegacy(state *blockState, blocker IPBlocker, ip string, now time.Time, cause *alert.Cause) {
	// Record a request against this tracker row only. A replacement must
	// never acquire the request when the old inventory becomes readable.
	var latest *blockedIP
	for i := range state.IPs {
		r := &state.IPs[i]
		if normalizeBlockIP(r.IP) == ip && (latest == nil || !r.BlockedAt.Before(latest.BlockedAt)) {
			latest = r
		}
	}
	if latest == nil || !now.Before(latest.ExpiresAt) {
		return
	}
	entry, current := legacyFirewallRow(blocker, ip)
	if !current {
		return
	}
	r := deferredRequest{
		IP: ip, BlockedAt: latest.BlockedAt, ExpiresAt: latest.ExpiresAt,
		Claim: localBlockClaim{At: now, Cause: cause, Customer: CustomerStanding(ip)},
	}
	if entry != nil {
		r.Claim.EngineStart, r.EngineReason = entry.BlockedAt, entry.Reason
	}
	d.request(r)
}

func (d *deferredClaims) save(path string) error {
	now := autoBlockNow()
	// The engine's lease can still stand beyond the tracker deadline. Give
	// an outstanding strike the same replay lifetime as a recorded claim.
	requested := make(map[string]bool)
	d.Requests = slices.DeleteFunc(d.Requests, func(r deferredRequest) bool {
		claim := centralBlock{ExpiresAt: r.ExpiresAt, Local: &r.Claim}
		if claim.expired(now) {
			return true
		}
		requested[r.IP] = true
		return false
	})
	for ip, owner := range d.Owners {
		if !requested[ip] && owner.Block.expired(now) {
			delete(d.Owners, ip)
		}
	}
	return atomicio.AtomicWriteJSON(filepath.Join(path, deferredClaimsFile), 0600, d)
}

// Older ownership records lack the action ID. Resolve it from the verified
// firewall rows only when a notice needs that proof.
func admissionClaimRows(path string) func() (map[string]firewall.BlockedEntry, error) {
	return sync.OnceValues(func() (map[string]firewall.BlockedEntry, error) {
		state, err := firewall.LoadState(path)
		if err != nil {
			return nil, err
		}
		rows := make(map[string]firewall.BlockedEntry, len(state.Blocked))
		for _, row := range state.Blocked {
			rows[row.ActionID] = row
		}
		return rows, nil
	})
}

func (c centralBlock) matchesAdmissionClaim(ip, action string, expires time.Time, readRows func() (map[string]firewall.BlockedEntry, error)) (bool, error) {
	if !c.Admission || !expires.Equal(c.ExpiresAt) {
		return false, nil
	}
	if c.ActionID != "" {
		return c.ActionID == action, nil
	}
	rows, err := readRows()
	if err != nil {
		return false, err
	}
	row := rows[action]
	return normalizeBlockIP(row.IP) == ip && c.matches(row), nil
}

func (d *deferredClaims) merge(path string, cb *centralBlocks) error {
	for ip, owner := range d.Owners {
		b := owner.Block
		if normalizeBlockIP(ip) != ip || ip == "" || b.BlockedAt.IsZero() || !b.ExpiresAt.After(b.BlockedAt) || b.Local != nil || b.Withdrawing != nil {
			return errors.New("invalid deferred block")
		}
		if cb.IPs[ip].BlockedAt.After(b.BlockedAt) {
			continue
		}
		if owner.Central {
			cb.put(ip, b)
		} else {
			cb.drop(ip)
		}
	}
	firewallRows := admissionClaimRows(path)
	for _, r := range d.Requests {
		if !r.valid() {
			return errors.New("invalid deferred local claim")
		}
		c, ok := cb.IPs[r.IP]
		if !ok || !c.ExpiresAt.Equal(r.ExpiresAt) {
			continue
		}
		switch {
		case r.ActionID == "":
			if c.Admission || !r.BlockedAt.Equal(c.BlockedAt) || (!r.Claim.EngineStart.IsZero() && r.EngineReason != c.Reason) {
				continue
			}
		case c.Local != nil:
			continue
		default:
			matches, err := c.matchesAdmissionClaim(r.IP, r.ActionID, r.ExpiresAt, firewallRows)
			if err != nil {
				return err
			}
			if !matches {
				continue
			}
		}
		if c.Local != nil {
			if !r.Claim.Customer || !c.Local.EngineStart.Equal(r.Claim.EngineStart) {
				continue
			}
			c.Local.Customer = true
		} else {
			c.Local = &r.Claim
		}
		cb.put(r.IP, c)
	}
	return nil
}

// Fold pending changes into the first readable inventory before any caller can
// prune, settle or lift a claim. A crash before removal repeats the same merge.
func readCentralBlocks(path string) (*centralBlocks, error) {
	cb, readErr := readCentralInventory(path)
	pendingPath := filepath.Join(path, deferredClaimsFile)
	data, err := osFS.ReadFile(pendingPath)
	if errors.Is(err, os.ErrNotExist) {
		return cb, readErr
	}
	var pending deferredClaims
	if err == nil {
		err = json.Unmarshal(data, &pending)
	}
	if err == nil && cb.unread != nil {
		cb.deferred = pending
		return cb, readErr
	}
	if err == nil {
		err = pending.merge(path, cb)
	}
	if err != nil {
		// Name the file: a damaged one holds ownership until it is repaired.
		err = fmt.Errorf("reading deferred block ownership %s: %w", pendingPath, err)
		return &centralBlocks{IPs: make(map[string]centralBlock), unread: err, deferredErr: err}, err
	}
	if err = saveCentralBlocks(path, cb); err == nil {
		err = osFS.Remove(pendingPath)
	}
	if err != nil {
		// The pending changes are known. Further blocks can still add to
		// them while the primary write or retirement awaits a retry.
		err = fmt.Errorf("committing deferred block ownership: %w", err)
		return &centralBlocks{IPs: make(map[string]centralBlock), unread: err, deferred: pending}, err
	}
	return cb, readErr
}

func (cb *centralBlocks) saveChanges(path string) error {
	if !cb.deferred.dirty {
		return cb.saveIfChanged(path)
	}

	if cb.deferredErr != nil {
		fmt.Fprintf(os.Stderr, "autoblock: saving deferred block ownership: %v\n", cb.deferredErr)
		return cb.deferredErr
	}
	if err := cb.deferred.save(path); err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: saving deferred block ownership: %v\n", err)
		return err
	}
	cb.deferred.dirty = false
	return nil
}
