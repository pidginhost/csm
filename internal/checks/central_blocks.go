package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// centralBlocksFile names the blocks central intelligence alone placed. It
// sits beside the tracker rather than in it: older builds read the tracker
// strictly and would refuse a new field.
const centralBlocksFile = "central_blocks.json"

// centralBlock is one central-only block as its tracker row recorded it.
// Reason is the engine reason it was applied with. Admission marks a block
// the admission owner applied, whose claims the ledger settles.
type centralBlock struct {
	Reason    string    `json:"reason"`
	BlockedAt time.Time `json:"blocked_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Admission bool      `json:"admission,omitempty"`
}

// Admission copies the firewall timestamps. Legacy records its start after
// the kernel call returns, so its tracker and firewall timestamps can differ.
func (c centralBlock) matches(entry firewall.BlockedEntry) bool {
	if c.Reason != entry.Reason {
		return false
	}
	if c.Admission {
		return entry.ActionID != "" && entry.BlockedAt.Equal(c.BlockedAt) && entry.ExpiresAt.Equal(c.ExpiresAt)
	}
	return entry.Automatic
}

// centralBlocks is read and written only while the autoBlockQueues work is
// held, the tracker's own lock.
type centralBlocks struct {
	IPs   map[string]centralBlock `json:"ips"`
	dirty bool
}

// loadCentralBlocks never fails a caller: a missing or damaged file holds no
// claims, so every block counts as local, as blocks placed before claims
// existed do.
func loadCentralBlocks(statePath string) *centralBlocks {
	cb := &centralBlocks{IPs: make(map[string]centralBlock)}
	path := filepath.Join(statePath, centralBlocksFile)
	data, err := osFS.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "autoblock: reading %s: %v; counting every block as local\n", path, err)
		}
		return cb
	}
	var disk centralBlocks
	err = json.Unmarshal(data, &disk)
	if err == nil {
		for raw, c := range disk.IPs {
			ip := net.ParseIP(raw)
			if ip == nil || c.BlockedAt.IsZero() || !c.ExpiresAt.After(c.BlockedAt) {
				err = errors.New("invalid central block")
				break
			}
			key := ip.String()
			if _, duplicate := cb.IPs[key]; duplicate {
				err = errors.New("duplicate central block address")
				break
			}
			cb.IPs[key] = c
			cb.dirty = cb.dirty || key != raw
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: reading %s: %v; counting every block as local\n", path, err)
		return &centralBlocks{IPs: make(map[string]centralBlock), dirty: true}
	}
	return cb
}

func saveCentralBlocks(statePath string, cb *centralBlocks) error {
	if err := atomicio.AtomicWriteJSON(filepath.Join(statePath, centralBlocksFile), 0o600, cb); err != nil {
		return err
	}
	cb.dirty = false
	return nil
}

// saveIfChanged writes only after a change, so blocks without claims never
// create the file.
func (cb *centralBlocks) saveIfChanged(statePath string) {
	if !cb.dirty {
		return
	}
	if err := saveCentralBlocks(statePath, cb); err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: persist %s failed: %v\n", filepath.Join(statePath, centralBlocksFile), err)
	}
}

// Claims are keyed by the canonical spelling of their address.
func (cb *centralBlocks) put(ip string, b centralBlock) {
	cb.IPs[normalizeBlockIP(ip)] = b
	cb.dirty = true
}

func (cb *centralBlocks) drop(ip string) {
	ip = normalizeBlockIP(ip)
	if _, ok := cb.IPs[ip]; ok {
		delete(cb.IPs, ip)
		cb.dirty = true
	}
}

// A live address can change owners between scans. Retire obsolete rows
// so a later subnet block cannot cite the finding for the former block.
func (cb *centralBlocks) dropReplacements(state *blockState, entries map[string]firewall.BlockedEntry) map[string]bool {
	replaced := make(map[string]bool)
	for ip, c := range cb.IPs {
		if e, ok := entries[ip]; ok && !c.matches(e) {
			replaced[ip] = true
			cb.drop(ip)
		}
	}
	if len(replaced) != 0 {
		state.IPs = slices.DeleteFunc(state.IPs, func(row blockedIP) bool { return replaced[normalizeBlockIP(row.IP)] })
	}
	return replaced
}

// prune keeps a claim only while the matching tracker row stands unexpired.
func (cb *centralBlocks) prune(state *blockState, now time.Time) {
	if len(cb.IPs) == 0 {
		return
	}
	standing := make(map[string]bool, len(cb.IPs))
	// Admission delivery can lag a replacement, so start times decide
	// ownership independently of the order the rows reached the tracker.
	for _, row := range state.IPs {
		ip := normalizeBlockIP(row.IP)
		c, ok := cb.IPs[ip]
		if !ok {
			continue
		}
		if row.BlockedAt.After(c.BlockedAt) {
			cb.drop(ip)
		} else if row.BlockedAt.Equal(c.BlockedAt) && now.Before(row.ExpiresAt) && now.Before(c.ExpiresAt) {
			standing[ip] = true
		}
	}
	for ip := range cb.IPs {
		if !standing[ip] {
			cb.drop(ip)
		}
	}
}

// claimed returns ip's central-only block when one stands now.
func (cb *centralBlocks) claimed(state *blockState, ip string, now time.Time) (centralBlock, bool) {
	ip = normalizeBlockIP(ip)
	c, ok := cb.IPs[ip]
	if !ok || !now.Before(c.ExpiresAt) {
		return centralBlock{}, false
	}
	for _, r := range state.IPs {
		if normalizeBlockIP(r.IP) == ip && r.BlockedAt.Equal(c.BlockedAt) {
			return c, true
		}
	}
	return centralBlock{}, false
}

// claimLocalBlock makes ip's central-only block local when a local detection
// asks to block the address: the block earns the strike and lengthening
// that request would have earned, and counts toward subnet blocks from now
// on. A block admission applied is the ledger's to settle. The caller holds
// the work and saves claims, then state.
func claimLocalBlock(cfg *config.Config, blocker IPBlocker, state *blockState, claims *centralBlocks, ip, findingID string, progress func()) []alert.Finding {
	// Dry run lengthens nothing.
	if blocker == nil || !isAutoResponseActive(cfg) {
		return nil
	}
	ip = normalizeBlockIP(ip)
	c, ok := claims.claimed(state, ip, autoBlockNow())
	if !ok || c.Admission {
		return nil
	}
	claims.drop(ip)
	req := ApplyBlockRequest{IP: ip, FindingID: findingID, TTL: c.ExpiresAt.Sub(c.BlockedAt)}
	expiresAt, escalation := repeatBlockDeadline(cfg, blocker, req, c.BlockedAt, progress)
	if escalation == "" {
		return nil
	}
	reason := c.Reason
	for i := range state.IPs {
		if normalizeBlockIP(state.IPs[i].IP) == ip && state.IPs[i].BlockedAt.Equal(c.BlockedAt) {
			state.IPs[i].ExpiresAt = expiresAt
			reason = state.IPs[i].Reason
		}
	}
	progress()
	if db := GetThreatDB(); db != nil {
		db.AddTemporary(ip, reason, expiresAt.Sub(autoBlockNow()))
	}
	return []alert.Finding{repeatBlockNotice(ip, escalation)}
}

// central reports a request central intelligence alone made.
func (req ApplyBlockRequest) central() bool { return req.Entry == admission.EntryCentral }
