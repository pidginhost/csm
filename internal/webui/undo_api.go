package webui

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// Recognised inverse-action keys. Each handler that records an undo entry
// sets one of these on the entry; apiUndoRun dispatches based on the value.
const (
	undoInverseThreatBlock       = "threat_bulk_unblock"
	undoInverseThreatUnblock     = "threat_bulk_block"
	undoInverseThreatWhitelist   = "threat_bulk_unwhitelist"
	undoInverseThreatUnwhitelist = "threat_bulk_whitelist"
	undoInverseFirewallUnblock   = "firewall_bulk_reblock"
	undoInverseFindingUndismiss  = "finding_undismiss"
)

// maxUndoPayloadSize bounds decompression of persisted data while leaving
// room for the threat-row snapshot behind the 500-item firewall action.
const maxUndoPayloadSize = 4 * 1024 * 1024

// undoPayloadIPs is the payload schema for every undo entry we currently
// generate: a list of IPs plus an optional reason and timeout. Future undo
// kinds can add their own payload structs alongside this one.
type undoPayloadIPs struct {
	BlockSnapshot  bool                             `json:"block_snapshot,omitempty"`
	RestoreBlocks  map[string]firewall.BlockedEntry `json:"restore_blocks,omitempty"`
	ExpectedBlocks map[string]firewall.BlockedEntry `json:"expected_blocks,omitempty"`
	IPs            []string                         `json:"ips"`
	Reason         string                           `json:"reason,omitempty"`
	Timeout        string                           `json:"timeout,omitempty"` // ParseDuration-compatible
	// RestoreThreats carries the threat-DB rows a bulk action removed so the
	// matching undo can put them back exactly.
	RestoreThreats []undoThreatRow `json:"restore_threats,omitempty"`
	// ExpectedThreats records the generation of each row left by a block.
	// An unblock or whitelist expects the removed row to remain absent.
	ExpectedThreats map[string]time.Time `json:"expected_threats,omitempty"`
	// RestoreAllows and RestoreWhitelist carry the whitelist allow rule and the
	// whitelist entry an address already had before a bulk whitelist. A zero
	// time is a permanent entry.
	RestoreAllows    map[string]firewall.AllowedEntry `json:"restore_allows,omitempty"`
	RestoreWhitelist map[string]time.Time             `json:"restore_whitelist,omitempty"`
	// ExpectedAllows carries every allow rule an address had right after a
	// bulk whitelist.
	ExpectedAllows map[string][]firewall.AllowedEntry `json:"expected_allows,omitempty"`
	// Dismissals carries what a finding dismissal changed so its undo can
	// list the finding again and re-arm its alerts.
	Dismissals []state.DismissUndo `json:"dismissals,omitempty"`
}

// undoThreatRow captures a removed threat-DB row's identity so undo can
// restore it with the same source and expiry, instead of resurrecting an
// auto-block row as a never-expiring operator block (or vice versa).
type undoThreatRow struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Undo is best effort. Callers holding the operator lock use appendUndoEntry
// directly so they can log the error after releasing the lock.
func (s *Server) recordUndoEntry(r *http.Request, action, inverse, summary string, payload undoPayloadIPs) string {
	id, err := s.appendUndoEntry(r, action, inverse, summary, payload)
	logRecordFailures(err)
	return id
}

func (s *Server) appendUndoEntry(r *http.Request, action, inverse, summary string, payload undoPayloadIPs) (string, error) {
	if r == nil {
		return "", nil
	}
	opkey := s.operatorKey(r)
	if opkey == "" {
		return "", nil
	}
	sdb := store.Global()
	if sdb == nil {
		return "", nil
	}
	raw, err := encodeUndoPayload(payload)
	if err != nil {
		return "", fmt.Errorf("encode undo entry: %w", err)
	}
	entry, err := sdb.AppendUndoEntry(opkey, store.UndoEntry{
		Targets: undoTargets(payload),
		Action:  action,
		Inverse: inverse,
		Payload: raw,
		Summary: summary,
	})
	if err != nil {
		return "", fmt.Errorf("record undo entry: %w", err)
	}
	return entry.ID, nil
}

// undoTargets names what an undo entry acts on: its IPs, or the finding keys
// of a dismissal.
func undoTargets(payload undoPayloadIPs) []string {
	if len(payload.IPs) > 0 {
		return payload.IPs
	}
	keys := make([]string, 0, len(payload.Dismissals))
	for _, d := range payload.Dismissals {
		keys = append(keys, d.Key)
	}
	return keys
}

func encodeUndoPayload(payload undoPayloadIPs) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxUndoPayloadSize {
		return nil, fmt.Errorf("undo payload exceeds %d bytes", maxUndoPayloadSize)
	}

	var compressed bytes.Buffer
	zw, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if compressed.Len() < len(raw) {
		return compressed.Bytes(), nil
	}
	return raw, nil
}

func decodeUndoPayload(raw []byte, payload *undoPayloadIPs) error {
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		return json.Unmarshal(raw, payload)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	decoded, readErr := io.ReadAll(io.LimitReader(zr, maxUndoPayloadSize+1))
	closeErr := zr.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	if len(decoded) > maxUndoPayloadSize {
		return fmt.Errorf("undo payload exceeds %d bytes", maxUndoPayloadSize)
	}
	return json.Unmarshal(decoded, payload)
}

// undoPendingView is the JSON shape returned to the client. The payload is
// stripped because the client only needs identity + summary to render the
// banner; the server keeps the payload for the actual undo run.
type undoPendingView struct {
	ID         string    `json:"id"`
	Action     string    `json:"action"`
	Inverse    string    `json:"inverse"`
	Summary    string    `json:"summary"`
	RecordedAt time.Time `json:"recorded_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// apiUndoPending returns the latest non-expired undo entry for the operator,
// or an empty object when no entry is queued.
func (s *Server) apiUndoPending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	opkey := s.operatorKey(r)
	if opkey == "" {
		writeJSONError(w, "Unauthenticated", http.StatusUnauthorized)
		return
	}
	sdb := store.Global()
	if sdb == nil {
		writeJSON(w, map[string]interface{}{})
		return
	}
	entry, ok, err := sdb.LatestUndoEntry(opkey)
	if err != nil {
		writeJSONError(w, "Store error", http.StatusInternalServerError)
		return
	}
	if !ok {
		writeJSON(w, map[string]interface{}{})
		return
	}
	writeJSON(w, undoPendingView{
		ID:         entry.ID,
		Action:     entry.Action,
		Inverse:    entry.Inverse,
		Summary:    entry.Summary,
		RecordedAt: entry.RecordedAt,
		ExpiresAt:  entry.RecordedAt.Add(store.UndoTTL),
	})
}

type undoRunRequest struct {
	ID string `json:"id"`
}

type undoRunResponse struct {
	OK      bool   `json:"ok"`
	Action  string `json:"action"`
	Inverse string `json:"inverse"`
	Count   int    `json:"count"`
	// Warnings names each address that was not put back, with the reason.
	Warnings []string `json:"warnings"`
	// Warning is about the changes that were undone.
	Warning string `json:"warning,omitempty"`
	// unblocked lists the addresses whose cPHulk login history is flushed
	// once the action lock is released.
	unblocked []string
}

// apiUndoRun consumes the named undo entry (or the most recent one when id
// is empty) and dispatches its inverse. Each successful undo also writes a
// "undo_<original>" audit entry so the trail records the reversal.
func (s *Server) apiUndoRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	opkey := s.operatorKey(r)
	if opkey == "" {
		writeJSONError(w, "Unauthenticated", http.StatusUnauthorized)
		return
	}
	var req undoRunRequest
	if err := decodeJSONBodyLimited(w, r, 4*1024, &req); err != nil {
		writeJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	sdb := store.Global()
	if sdb == nil {
		writeJSONError(w, "Store unavailable", http.StatusServiceUnavailable)
		return
	}
	unlock := s.lockThreatActions()
	defer unlock()
	var (
		entry store.UndoEntry
		ok    bool
		err   error
	)
	if req.ID == "" {
		entry, ok, err = sdb.LatestUndoEntry(opkey)
		if err == nil && ok {
			entry, ok, err = sdb.ConsumeUndoEntry(opkey, entry.ID)
		}
	} else {
		entry, ok, err = sdb.ConsumeUndoEntry(opkey, req.ID)
	}
	if err != nil {
		unlock()
		writeJSONError(w, "Store error", http.StatusInternalServerError)
		return
	}
	if !ok {
		unlock()
		writeJSONError(w, "Undo window expired", http.StatusGone)
		return
	}

	// A finding dismissal can flush the whole finding store and never
	// touches address state. Only IP inverses need the lock after consumption.
	if entry.Inverse == undoInverseFindingUndismiss {
		unlock()
	}
	resp, runErr := s.runUndoEntry(entry)
	unlock()
	targets := strings.Join(entry.Targets, ", ")
	if runErr != nil {
		// The entry is consumed and the inverse may have run part way, so the
		// attempt is recorded even though it failed.
		s.auditLog(r, "undo_"+entry.Action+"_failed", targets, entry.Summary+": "+runErr.Error())
		fields := map[string]string{"error": runErr.Error()}
		if resp.Warning != "" {
			fields["warning"] = resp.Warning
		}
		writeJSONStatus(w, http.StatusInternalServerError, fields)
		return
	}
	detail := entry.Summary + ": " + targets
	if len(resp.Warnings) > 0 {
		detail += "; not undone: " + strings.Join(resp.Warnings, "; ")
	}
	s.auditLog(r, "undo_"+entry.Action, fmt.Sprintf("%d items", resp.Count), detail)
	_ = flushCphulkIPs(resp.unblocked) // best effort
	writeJSON(w, resp)
}

func (s *Server) runUndoEntry(entry store.UndoEntry) (undoRunResponse, error) {
	var payload undoPayloadIPs
	if len(entry.Payload) > 0 {
		if err := decodeUndoPayload(entry.Payload, &payload); err != nil {
			return undoRunResponse{}, fmt.Errorf("decode payload: %w", err)
		}
	}
	resp := undoRunResponse{
		OK:       true,
		Action:   entry.Action,
		Inverse:  entry.Inverse,
		Warnings: []string{},
	}
	var warnings []string
	var pending firewall.PendingAudit
	switch entry.Inverse {
	case undoInverseThreatBlock:
		// Original action blocked IPs; inverse unblocks them and puts back
		// the evidence that was on file before the block.
		var err error
		resp.Count, resp.unblocked, warnings, err = s.undoBulkBlock(payload, &pending)
		if err != nil {
			return undoRunResponse{}, err
		}
	case undoInverseThreatUnblock:
		// Original unblocked IPs; inverse re-blocks them with the saved reason.
		// The payload is self-written state, so a bad timeout falls back to
		// the default instead of failing the undo.
		timeout, terr := parseDuration(payload.Timeout)
		if terr != nil || timeout == 0 {
			timeout = 24 * time.Hour
		}
		reason := payload.Reason
		if reason == "" {
			reason = "Undo: re-block via CSM Web UI"
		}
		var err error
		resp.Count, warnings, err = s.undoBulkReblock(payload.IPs, reason, timeout, &pending)
		if err != nil {
			return undoRunResponse{}, err
		}
	case undoInverseThreatWhitelist:
		resp.Count, warnings = s.undoBulkWhitelist(payload, &pending)
	case undoInverseThreatUnwhitelist:
		resp.Count = s.undoBulkUnwhitelist(payload.IPs)
	case undoInverseFirewallUnblock:
		if payload.BlockSnapshot {
			var err error
			resp.Count, _, warnings, err = s.undoSnapshotBlocks(payload, false, &pending)
			if err != nil {
				return undoRunResponse{}, err
			}
			break
		}

		reason := payload.Reason
		if reason == "" {
			reason = "Undo: re-block via CSM Web UI"
		}
		timeout, terr := parseDuration(payload.Timeout)
		if terr != nil || timeout == 0 {
			timeout = 24 * time.Hour
		}
		var err error
		resp.Count, warnings, err = s.undoBulkReblock(payload.IPs, reason, timeout, &pending)
		if err != nil {
			return undoRunResponse{}, err
		}
		restoreUndoThreatRows(payload.RestoreThreats)
	case undoInverseFindingUndismiss:
		for _, d := range payload.Dismissals {
			if s.store.UndoDismiss(d) {
				resp.Count++
			}
		}
		// Save now, once for all keys: a dismissal already on disk would
		// otherwise survive a crash and suppress the restored finding. A
		// failed write stays pending for the next due flush.
		if resp.Count > 0 {
			if err := s.store.Flush(); err != nil {
				log.Printf("webui: save undo of dismissal: %v", err)
			}
		}
	default:
		return undoRunResponse{}, fmt.Errorf("unknown inverse action %q", entry.Inverse)
	}
	if pending {
		resp.Warning = blockop.BatchAuditPendingWarning
	}
	if resp.Count == 0 && len(warnings) > 0 {
		resp.OK = false
		return resp, fmt.Errorf("no undo completed: %s", strings.Join(warnings, "; "))
	}
	resp.Warnings = append(resp.Warnings, warnings...)
	return resp, nil
}

// A later write invalidates pending undos, but cannot retire an entry
// already consumed by a request or one still being assembled.
func checkThreat(ip string, versions map[string]time.Time) error {
	db := store.Global()
	if db == nil {
		return nil
	}
	row, found, err := db.ReadPermanentBlock(ip)
	if err != nil {
		return fmt.Errorf("read threat evidence: %w", err)
	}
	stamp, expected := versions[ip]
	live := found && !row.Expired(time.Now())
	if live != expected || live && !row.BlockedAt.Equal(stamp) {
		return errors.New("threat evidence changed since the action")
	}
	return nil
}

func snapshotTime(times map[string]time.Time, ip string) *time.Time {
	if t, ok := times[ip]; ok {
		return &t
	}
	return nil
}

func (p undoPayloadIPs) restoreChange(ip string, rows []undoThreatRow) *store.ThreatChange {
	change := &store.ThreatChange{ExpectedAt: snapshotTime(p.ExpectedThreats, ip)}
	if len(rows) == 0 {
		return change
	}
	row := rows[0]
	now := time.Now()
	switch {
	case shouldRestoreUndoThreatAsPermanent(row, now):
		row.Source = store.ThreatSourceOperator
	case !row.ExpiresAt.After(now):
		return change
	case row.Source != store.ThreatSourceOperator:
		row.Source = store.ThreatSourceAutoBlock
	}
	change.Block = &store.PermanentBlockEntry{Reason: row.Reason, Source: row.Source, ExpiresAt: row.ExpiresAt}
	return change
}

// The daemon can commit a decision while the firewall applies the inverse.
// Recheck the snapshot as part of the write that restores the evidence.
func (p undoPayloadIPs) undoFirewall(ip string, change *store.ThreatChange, pending *firewall.PendingAudit, apply func() error) error {
	if change != nil {
		if err := checkThreat(ip, p.ExpectedThreats); err != nil {
			return err
		}
	}
	if err := pending.Settle(apply()); err != nil || change == nil {
		return err
	}
	if tdb, sdb := checks.GetThreatDB(), store.Global(); tdb != nil && sdb != nil {
		if err := tdb.ApplyThreatChange(sdb, ip, *change); err != nil {
			return fmt.Errorf("firewall changed but threat records left alone: %w", err)
		}
	}
	return nil
}

// captureUndoThreatRow snapshots the live threat row for ip. With
// temporaryOnly set it captures only rows tied to a firewall block, which is
// exactly the set a firewall unblock drops.
func captureUndoThreatRow(ip string, temporaryOnly bool) (undoThreatRow, bool) {
	sdb := store.Global()
	if sdb == nil {
		return undoThreatRow{}, false
	}
	entry, ok := sdb.GetPermanentBlock(ip)
	if !ok || entry.Expired(time.Now()) {
		return undoThreatRow{}, false
	}
	if temporaryOnly && !entry.TiedToFirewallBlock() {
		return undoThreatRow{}, false
	}
	return undoThreatRow{
		IP:        entry.IP,
		Reason:    entry.Reason,
		Source:    entry.Source,
		ExpiresAt: entry.ExpiresAt,
	}, true
}

func restoreUndoThreatRows(rows []undoThreatRow) {
	tdb := checks.GetThreatDB()
	if tdb == nil {
		return
	}
	now := time.Now()
	for _, row := range rows {
		if _, err := parseRecordedIP(row.IP); err != nil {
			continue
		}
		if shouldRestoreUndoThreatAsPermanent(row, now) {
			tdb.AddPermanent(row.IP, row.Reason)
			continue
		}
		if row.ExpiresAt.IsZero() {
			continue
		}
		ttl := time.Until(row.ExpiresAt)
		if ttl <= 0 {
			continue // already lapsed; nothing worth restoring
		}
		// A timed operator block keeps its operator source: restoring it as
		// auto-block evidence would let the auto-block cleanup paths delete
		// an operator's deliberate block.
		if row.Source == store.ThreatSourceOperator {
			tdb.AddOperatorTemporary(row.IP, row.Reason, ttl)
			continue
		}
		// AddTemporary would drop the row for an address a feed also lists.
		_ = tdb.AddTemporaryUntil(row.IP, row.Reason, row.ExpiresAt)
	}
}

func shouldRestoreUndoThreatAsPermanent(row undoThreatRow, now time.Time) bool {
	if row.Source == store.ThreatSourceOperator {
		return row.ExpiresAt.IsZero()
	}
	if row.Source != "" || !row.ExpiresAt.IsZero() {
		return false
	}
	legacy := store.PermanentBlockEntry{Reason: row.Reason}
	return !legacy.Expired(now)
}

// undoBulkBlock returns how many addresses it put back, the ones it left
// unblocked and a warning for each one the firewall refused to change.
func (s *Server) undoBulkBlock(payload undoPayloadIPs, pending *firewall.PendingAudit) (count int, unblocked, warnings []string, err error) {
	if payload.BlockSnapshot {
		return s.undoSnapshotBlocks(payload, true, pending)
	}
	if s.blocker == nil {
		return 0, nil, nil, fmt.Errorf("firewall engine not available")
	}
	for _, ip := range payload.IPs {
		if _, err := parseAndValidateIP(ip); err != nil {
			continue
		}
		if err := pending.Settle(s.blocker.UnblockIP(ip)); err != nil {
			warnings = append(warnings, ip+": "+err.Error())
			continue
		}
		if tdb := checks.GetThreatDB(); tdb != nil {
			tdb.RemovePermanent(ip)
		}
		restoreUndoThreatRows(threatRowsForIP(payload.RestoreThreats, ip))
		unblocked = append(unblocked, ip)
	}
	return len(unblocked), unblocked, warnings, nil
}

func (s *Server) undoBulkReblock(ips []string, reason string, timeout time.Duration, pending *firewall.PendingAudit) (count int, warnings []string, err error) {
	if s.blocker == nil {
		return 0, nil, fmt.Errorf("firewall engine not available")
	}
	for _, ip := range ips {
		if _, err := parseAndValidateIP(ip); err != nil {
			continue
		}
		if err := pending.Settle(blockop.ForceBlock(s.blocker, ip, reason, firewall.SourceWebUI, timeout, false)); err != nil {
			warnings = append(warnings, ip+": "+err.Error())
			continue
		}
		count++
	}
	return count, warnings, nil
}

// undoBulkWhitelist puts each address back as it was before the whitelist:
// its own allow rule and whitelist entry, its firewall block and its threat
// evidence. An address the firewall refused to change, or that a later
// decision changed, stays as it is.
func (s *Server) undoBulkWhitelist(payload undoPayloadIPs, pending *firewall.PendingAudit) (count int, warnings []string) {
	whitelist := whitelistDeadlines()
	for _, ip := range payload.IPs {
		if _, err := parseAndValidateIP(ip); err != nil {
			continue
		}
		if until, listed := whitelist[ip]; payload.BlockSnapshot && checks.GetThreatDB() != nil && (!listed || !until.IsZero()) {
			warnings = append(warnings, ip+": whitelist entry changed since the action; undo is no longer available")
			continue
		}
		var priorAllow *firewall.AllowedEntry
		if entry, ok := payload.RestoreAllows[ip]; ok {
			priorAllow = &entry
		}
		// Leaving the rule the whitelist added would let a mis-whitelisted
		// attacker bypass every future block.
		var change *store.ThreatChange
		if payload.BlockSnapshot {
			change = payload.restoreChange(ip, threatRowsForIP(payload.RestoreThreats, ip))
			until := snapshotTime(payload.RestoreWhitelist, ip)
			if until != nil && !until.IsZero() && !until.After(time.Now()) {
				until = nil
			}
			change.Whitelist = &store.WhitelistChange{Before: &time.Time{}, After: until}
		}
		err := payload.undoFirewall(ip, change, pending, func() error {
			return s.restoreWhitelistAllow(ip, payload, priorAllow)
		})
		if err != nil {
			warnings = append(warnings, ip+": "+err.Error())
			continue
		}
		if !payload.BlockSnapshot {
			if tdb := checks.GetThreatDB(); tdb != nil {
				until, listed := payload.RestoreWhitelist[ip]
				switch {
				case listed && until.IsZero():
					tdb.AddWhitelist(ip)
				case listed && time.Until(until) > 0:
					tdb.TempWhitelist(ip, time.Until(until))
				default:
					tdb.RemoveWhitelist(ip)
				}
			}
			restoreUndoThreatRows(threatRowsForIP(payload.RestoreThreats, ip))
		}
		if prior := unexpiredBlock(payload.RestoreBlocks, ip); prior != nil {
			if err := pending.Settle(s.restoreBlock(ip, nil, prior)); err != nil {
				warnings = append(warnings, ip+": firewall block not restored: "+err.Error())
				continue
			}
		}
		count++
	}
	return count, warnings
}

// restoreWhitelistAllow replaces the allow rule a whitelist wrote for ip with
// the one it had overwritten, or removes it. Rules of other sources stay.
// It refuses when the address was blocked or its rules changed since.
func (s *Server) restoreWhitelistAllow(ip string, payload undoPayloadIPs, prior *firewall.AllowedEntry) error {
	if restorer, ok := s.blocker.(allowRestorer); ok && payload.BlockSnapshot {
		return restorer.RestoreAllowIfUnchanged(ip, firewall.SourceWhitelist, payload.ExpectedAllows[ip], prior)
	}
	if prior != nil && prior.ExpiresAt.IsZero() {
		if allower, ok := s.blocker.(ipAllower); ok {
			return allower.AllowIP(ip, prior.Reason, firewall.SourceWhitelist)
		}
	}
	if prior != nil {
		if ttl := time.Until(prior.ExpiresAt); ttl > 0 {
			if allower, ok := s.blocker.(ipTempAllower); ok {
				return allower.TempAllowIP(ip, prior.Reason, firewall.SourceWhitelist, ttl)
			}
		}
	}
	if remover, ok := s.blocker.(allowSourceRemover); ok {
		return remover.RemoveAllowIPBySource(ip, firewall.SourceWhitelist)
	}
	return nil
}

func (s *Server) undoBulkUnwhitelist(ips []string) int {
	count := 0
	for _, ip := range ips {
		if _, err := parseAndValidateIP(ip); err != nil {
			continue
		}
		if tdb := checks.GetThreatDB(); tdb != nil {
			tdb.AddWhitelist(ip)
		}
		count++
	}
	return count
}
