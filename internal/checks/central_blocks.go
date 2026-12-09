package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/atomicio"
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
	if err := json.Unmarshal(data, cb); err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: reading %s: %v; counting every block as local\n", path, err)
		return &centralBlocks{IPs: make(map[string]centralBlock), dirty: true}
	}
	if cb.IPs == nil {
		cb.IPs = make(map[string]centralBlock)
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

func (cb *centralBlocks) put(ip string, b centralBlock) {
	cb.IPs[ip] = b
	cb.dirty = true
}

func (cb *centralBlocks) drop(ip string) {
	if _, ok := cb.IPs[ip]; ok {
		delete(cb.IPs, ip)
		cb.dirty = true
	}
}

// only returns the addresses held by a central-only block now. A claim
// counts only while a tracker row of the same address and start stands
// unexpired; any other claim is left behind by a removed or replaced block
// and is dropped.
func (cb *centralBlocks) only(state *blockState, now time.Time) map[string]bool {
	rows := make(map[string][]time.Time, len(state.IPs))
	for _, r := range state.IPs {
		rows[r.IP] = append(rows[r.IP], r.BlockedAt)
	}
	out := make(map[string]bool, len(cb.IPs))
	for ip, c := range cb.IPs {
		matched := false
		for _, at := range rows[ip] {
			if at.Equal(c.BlockedAt) {
				matched = true
				break
			}
		}
		if !matched || !now.Before(c.ExpiresAt) {
			cb.drop(ip)
			continue
		}
		out[ip] = true
	}
	return out
}

// central reports a request central intelligence alone made.
func (req ApplyBlockRequest) central() bool { return req.Entry == admission.EntryCentral }
