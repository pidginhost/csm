package incident

import (
	"cmp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// A call is provisional. Neither snapshots nor a concurrent store write
// should see a request until the hand-off returns BlockPending.
type blockCall struct {
	inc     *Incident
	request BlockRequest
	applied *AppliedBlock
	// The blocker can shorten a request under the block state lock.
	// Publish before admission can deliver, without taking the correlator lock.
	customerTTL atomic.Int64
}

func (call *blockCall) selected() BlockRequest {
	return call.request.limited(time.Duration(call.customerTTL.Load()))
}

func (c *Correlator) blockCallLocked(inc *Incident) *blockCall {
	call := cmp.Or(c.pendingIncidentBlocks[inc.ID], c.pendingSprayBlocks[inc.ID])
	if call == nil || call.inc != inc {
		return nil
	}
	return call
}

func (c *Correlator) finishBlockLocked(inc *Incident, call *blockCall, answer BlockAnswer) *queuedPersist {
	r := call.selected()
	switch answer {
	case BlockLive:
		inc.placeBlock(r, r.At, r.At.Add(r.TTL))
	case BlockPending:
		if b := call.applied; b != nil {
			inc.placeBlock(r.limited(b.CustomerTTL), b.At, b.ExpiresAt)
			return c.queueBlockSaveLocked(inc)
		}
		inc.waitForBlock(r)
	default:
		return nil
	}
	c.markPersistedLocked(inc.ID, c.now())
	req, _ := c.queuePersistLocked(*inc)
	return req
}

func (inc *Incident) waitForBlock(request BlockRequest) {
	// Keep a queue window's worth of attempts, even if the clock steps
	// backwards. An earlier block can reach the outbox before a retry but
	// arrive here after it.
	const limit = int(admission.QueueAgeLimit / blockRequestHold)
	if inc.BlockRequest.IP != "" {
		if len(inc.EarlierBlockRequests) >= limit {
			inc.EarlierBlockRequests = inc.EarlierBlockRequests[len(inc.EarlierBlockRequests)-limit+1:]
		}
		inc.EarlierBlockRequests = append(inc.EarlierBlockRequests, inc.BlockRequest)
	}
	inc.BlockRequest = request
}

func (inc *Incident) clearBlockRequests() {
	inc.BlockRequest = BlockRequest{}
	inc.EarlierBlockRequests = nil
}

func (inc *Incident) placeBlock(request BlockRequest, at, expires time.Time) {
	inc.AutoBlock = AutoBlockState{Count: inc.AutoBlock.Count + 1, LastAt: at, ExpiresAt: expires}
	inc.Actions = append(inc.Actions, IncidentAction{Time: at, Action: request.Action, Result: "ok", Details: request.Details})
	inc.clearBlockRequests()
}

// An outbox delivery can outlive the standing that shortened a request.
// Use the limit selected at hand-off or reservation.
func (r BlockRequest) limited(ttl time.Duration) BlockRequest {
	if ttl > 0 && ttl < r.TTL {
		if prefix, ok := strings.CutSuffix(r.Details, blockDurationLabel(r.TTL)); ok {
			r.Details = prefix + blockDurationLabel(ttl)
		}
		r.TTL = ttl
	}
	return r
}

func (inc *Incident) settleBlock(b AppliedBlock) bool {
	if b.answers(inc.BlockRequest) {
		inc.placeBlock(inc.BlockRequest.limited(b.CustomerTTL), b.At, b.ExpiresAt)
		return true
	}
	for _, r := range inc.EarlierBlockRequests {
		if b.answers(r) {
			inc.placeBlock(r.limited(b.CustomerTTL), b.At, b.ExpiresAt)
			return true
		}
	}
	return false
}

// BlocksApplied settles verified blocks once. False leaves the outbox
// unacknowledged while a hand-off or its durable write is outstanding.
func (c *Correlator) BlocksApplied(blocks []AppliedBlock) bool {
	if len(blocks) == 0 {
		return true
	}
	byIP := make(map[string][]AppliedBlock, len(blocks))
	for _, b := range blocks {
		ip := normalizeIncidentRemoteIP(b.IP)
		byIP[ip] = append(byIP[ip], b)
	}
	var persist []*queuedPersist
	ready := true
	c.mu.Lock()
	for id, save := range c.blockSaves {
		select {
		case <-save.done:
			delete(c.blockSaves, id)
			if inc := c.incidents[id]; save.failed && inc != nil {
				if req := c.queueBlockSaveLocked(inc); req != nil {
					persist = append(persist, req)
				}
			}
		default:
		}
	}
	for _, inc := range c.incidents {
		if !incidentStatusActive(inc.Status) {
			continue
		}
		for _, b := range byIP[inc.BlockRequest.IP] {
			if inc.settleBlock(b) {
				if req := c.queueBlockSaveLocked(inc); req != nil {
					persist = append(persist, req)
				}
				break
			}
		}
		if call := c.blockCallLocked(inc); call != nil {
			for _, b := range byIP[call.request.IP] {
				if b.answers(call.selected()) {
					call.applied = &b
					ready = false
					break
				}
			}
		}
	}
	c.mu.Unlock()
	return c.saveBlocks(persist) && ready
}

func (c *Correlator) queueBlockSaveLocked(inc *Incident) *queuedPersist {
	c.markPersistedLocked(inc.ID, c.now())
	req, ok := c.queuePersistLocked(*inc)
	if ok {
		c.blockSaves[inc.ID] = req
	}
	return req
}

// A failed write must retry the latest snapshot, never replay the mutation
// or overwrite an intervening operator decision with the failed snapshot.
func (c *Correlator) saveBlocks(batch []*queuedPersist) bool {
	c.runQueuedPersists(batch)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, req := range batch {
		if !req.failed && c.blockSaves[req.snap.ID] == req {
			delete(c.blockSaves, req.snap.ID)
		}
	}
	return len(c.blockSaves) == 0
}
