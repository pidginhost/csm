package webui

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/threat"
)

func (s *Server) handleThreat(w http.ResponseWriter, r *http.Request) {
	s.renderTemplate(w, r, "threat.html", map[string]string{
		"Hostname": s.cfg.Hostname,
	})
}

// GET /api/v1/threat/stats
func (s *Server) apiThreatStats(w http.ResponseWriter, r *http.Request) {
	adb := attackdb.Global()
	if adb == nil {
		writeJSONError(w, "attack database not initialized", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, adb.Stats())
}

// GET /api/v1/threat/top-attackers?limit=25[&spam_only=1]
func (s *Server) apiThreatTopAttackers(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 25)
	if limit > 200 {
		limit = 200
	}
	adb := attackdb.Global()
	if adb == nil {
		writeItems(w, []struct{}{}, map[string]interface{}{"offset": 0, "limit": limit, "truncated": false})
		return
	}

	// One record past the limit tells whether the list was cut. Spam-only
	// records score 0, so the spam filter lists them by spam score instead.
	now := time.Now()
	var recs []*attackdb.IPRecord
	if r.URL.Query().Get("spam_only") == "1" {
		recs = adb.TopSpamSenders(limit+1, now)
	} else {
		recs = adb.TopAttackers(limit + 1)
	}
	truncated := len(recs) > limit
	if truncated {
		recs = recs[:limit]
	}

	// Enrich with unified intelligence
	ips := make([]string, len(recs))
	for i, rec := range recs {
		ips[i] = rec.IP
	}
	intels := threat.LookupBatch(ips, s.cfg.StatePath)

	type enriched struct {
		*attackdb.IPRecord
		UnifiedScore int    `json:"unified_score"`
		Verdict      string `json:"verdict"`
		AbuseScore   int    `json:"abuse_score"`
		InThreatDB   bool   `json:"in_threat_db"`
		Blocked      bool   `json:"currently_blocked"`
		Country      string `json:"country,omitempty"`
		ASOrg        string `json:"as_org,omitempty"`
		SpamScore    int    `json:"spam_score,omitempty"`
	}

	results := make([]enriched, len(recs))
	for i, rec := range recs {
		if intels[i].BlockStateError != nil {
			writeJSONError(w, "Firewall state unavailable", http.StatusInternalServerError)
			return
		}
		results[i] = enriched{
			IPRecord:     rec,
			UnifiedScore: intels[i].UnifiedScore,
			Verdict:      intels[i].Verdict,
			AbuseScore:   intels[i].AbuseScore,
			InThreatDB:   intels[i].InThreatDB,
			Blocked:      intels[i].CurrentlyBlocked,
			SpamScore:    attackdb.SpamScore(rec.Mail, now),
		}
	}
	if gdb := s.geoIPDB.Load(); gdb != nil {
		ips := make([]string, len(recs))
		for i, rec := range recs {
			ips[i] = rec.IP
		}
		for i, geo := range gdb.LookupAll(ips) {
			results[i].Country = geo.Country
			results[i].ASOrg = geo.ASOrg
		}
	}

	writeItems(w, results, map[string]interface{}{"offset": 0, "limit": limit, "truncated": truncated})
}

// GET /api/v1/threat/ip?ip=1.2.3.4
func (s *Server) apiThreatIP(w http.ResponseWriter, r *http.Request) {
	parsed := net.ParseIP(r.URL.Query().Get("ip"))
	if parsed == nil {
		writeJSONError(w, "invalid or missing ip parameter", http.StatusBadRequest)
		return
	}
	ip := parsed.String()

	intel := threat.Lookup(ip, s.cfg.StatePath)
	if intel.BlockStateError != nil {
		writeJSONError(w, "Firewall state unavailable", http.StatusInternalServerError)
		return
	}

	// Enrich with GeoIP data if available
	if gdb := s.geoIPDB.Load(); gdb != nil {
		geo := gdb.Lookup(ip)
		intel.Country = geo.Country
		intel.CountryName = geo.CountryName
		intel.City = geo.City
		intel.ASN = geo.ASN
		intel.ASOrg = geo.ASOrg
		intel.Network = geo.Network
	}

	writeJSON(w, intel)
}

// threatEventView is an attack event as the API sends it: sev is a label.
type threatEventView struct {
	attackdb.Event
	Severity string `json:"sev"`
}

// GET /api/v1/threat/events?ip=1.2.3.4&limit=50
func (s *Server) apiThreatEvents(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	if ip == "" || net.ParseIP(ip) == nil {
		writeJSONError(w, "invalid or missing ip parameter", http.StatusBadRequest)
		return
	}

	limit := queryInt(r, "limit", 50)
	if limit > 500 {
		limit = 500
	}

	adb := attackdb.Global()
	if adb == nil {
		writeItems(w, []threatEventView{}, map[string]interface{}{"offset": 0, "limit": limit, "truncated": false})
		return
	}

	// One event past the limit tells whether older events were left out.
	events := adb.QueryEvents(ip, limit+1)
	truncated := len(events) > limit
	if truncated {
		events = events[:limit]
	}
	views := make([]threatEventView, len(events))
	for i, ev := range events {
		views[i] = threatEventView{Event: ev, Severity: alert.Severity(ev.Severity).String()}
	}
	writeItems(w, views, map[string]interface{}{"offset": 0, "limit": limit, "truncated": truncated})
}

// GET /api/v1/threat/db-stats
func (s *Server) apiThreatDBStats(w http.ResponseWriter, r *http.Request) {
	result := make(map[string]interface{})

	if tdb := checks.GetThreatDB(); tdb != nil {
		result["threat_db"] = tdb.Stats()
	}
	if adb := attackdb.Global(); adb != nil {
		result["attack_db"] = map[string]interface{}{
			"total_ips": adb.TotalIPs(),
			"top_line":  adb.FormatTopLine(),
		}
	}

	writeJSON(w, result)
}

// POST /api/v1/threat/whitelist-ip - mark an IP as a known customer
// Unblocks, removes from threat DB + attack DB, adds to whitelist.
func (s *Server) apiThreatWhitelistIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "IP is required", http.StatusBadRequest)
		return
	}
	parsedIP, err := parseAllowIP(req.IP)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Every downstream key (firewall, threat DB, attack DB, audit) uses the
	// canonical form; a padded or upper-case spelling validated but then
	// matched nothing and still answered 200.
	req.IP = parsedIP.String()

	actions, pending, releaseErr := s.releaseIP(req.IP, ipRelease{allow: releaseAllow, reason: "CSM whitelist: customer IP"})

	res := blockop.Result{IP: req.IP, AuditPending: pending, CoveringSubnet: blockop.CoveringSubnet(s.blocker, req.IP)}
	detail := "permanent whitelist"
	if res.CoveringSubnet != "" {
		detail += "; " + blockop.SubnetWarning(res.CoveringSubnet)
	}
	s.auditLog(r, "whitelist_ip", req.IP, detail)
	if releaseErr != nil {
		writeFirewallActionError(w, "IP action incomplete: "+releaseErr.Error(), pending)
		return
	}
	resp := operatorActionReply(res)
	resp["actions"] = actions
	writeOK(w, resp)
}

// GET /api/v1/threat/whitelist - list all whitelisted IPs
func (s *Server) apiThreatWhitelist(w http.ResponseWriter, r *http.Request) {
	tdb := checks.GetThreatDB()
	if tdb == nil {
		writeAll(w, []checks.WhitelistIP{})
		return
	}
	writeAll(w, tdb.WhitelistedIPs())
}

// POST /api/v1/threat/unwhitelist-ip - remove an IP from the whitelist
func (s *Server) apiThreatUnwhitelistIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "IP is required", http.StatusBadRequest)
		return
	}
	parsedIP, err := parseRecordedIP(req.IP)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Every downstream key (firewall, threat DB, attack DB, audit) uses the
	// canonical form; a padded or upper-case spelling validated but then
	// matched nothing and still answered 200.
	req.IP = parsedIP.String()

	unlock := s.lockThreatActions()
	defer unlock()
	if tdb := checks.GetThreatDB(); tdb != nil {
		if tdb.IsConfigWhitelisted(req.IP) {
			unlock()
			writeJSONError(w, "IP is managed by reputation.whitelist; edit the config and reload", http.StatusConflict)
			return
		}
		tdb.RemoveWhitelist(req.IP)
	}
	var pending firewall.PendingAudit
	// Also remove from firewall allow list
	if s.blocker != nil {
		if remover, ok := s.blocker.(allowRemover); ok {
			if err := pending.Settle(remover.RemoveAllowIP(req.IP)); err != nil {
				unlock()
				s.auditLog(r, "unwhitelist_ip_failed", req.IP, err.Error())
				writeJSONError(w, "Remove firewall allow rule: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}

	unlock()
	s.auditLog(r, "unwhitelist_ip", req.IP, "removed from runtime whitelist and firewall allow list")
	writeOK(w, withAuditWarning(map[string]interface{}{"ip": req.IP}, pending))
}

// manualBlockTTL is the lifetime of the Web UI "Block (24h)" action. The
// threat evidence it records carries the same expiry, so the address stops
// counting as malicious when the firewall block lapses.
const manualBlockTTL = 24 * time.Hour

const (
	manualBlockReason        = "Manually blocked via CSM Web UI"
	manualPermBlockReason    = "Permanently blocked via CSM Web UI"
	bulkBlockReason          = "Bulk blocked via CSM Web UI"
	bulkPermanentBlockReason = "Bulk permanently blocked via CSM Web UI"
	bulkWhitelistReason      = "CSM bulk whitelist"
)

// POST /api/v1/threat/block-ip - manually block an IP for 24 hours.
func (s *Server) apiThreatBlockIP(w http.ResponseWriter, r *http.Request) {
	s.operatorBlockIP(w, r, false)
}

// POST /api/v1/threat/block-ip-permanent - block an IP with no expiry.
// Permanence is chosen by the authenticated operator action alone: no
// request field can turn the 24h block into a permanent one.
func (s *Server) apiThreatBlockIPPermanent(w http.ResponseWriter, r *http.Request) {
	s.operatorBlockIP(w, r, true)
}

func (s *Server) operatorBlockIP(w http.ResponseWriter, r *http.Request, permanent bool) {
	if r.Method != "POST" {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "IP is required", http.StatusBadRequest)
		return
	}
	reason := manualBlockReason
	ttl := manualBlockTTL
	if permanent {
		reason = manualPermBlockReason
		ttl = 0
	}

	action := blockop.Begin(s.lifetimeBlocker(), s.incidentCorrelator)
	defer action.End()
	res, err := action.BlockAddress(blockop.BlockRequest{
		IP:         req.IP,
		Reason:     reason,
		Source:     firewall.SourceWebUI,
		TTL:        ttl,
		KeepLonger: true,
		Evidence:   true, // with the same lifetime as the block
	})
	action.End()
	switch {
	case errors.Is(err, firewall.ErrPermanentBlock), errors.Is(err, firewall.ErrLongerBlock):
		writeJSONError(w, "block failed: "+err.Error(), http.StatusConflict)
		return
	case errors.Is(err, blockop.ErrUnavailable):
		writeJSONError(w, err.Error(), http.StatusServiceUnavailable)
		return
	case err != nil:
		writeOperatorActionError(w, "block failed", err)
		return
	}
	logRecordFailures(res.Failures...)
	lifetime := "for 24h"
	if permanent {
		lifetime = "permanently"
	}
	actions := []string{"blocked in firewall " + lifetime}
	if res.ThreatRecorded {
		actions = append(actions, "added to threat DB "+lifetime)
	}
	if res.AttackRecorded {
		actions = append(actions, "recorded in attack DB")
	}
	if permanent {
		s.auditLog(r, "block_ip_permanent", res.IP, "manual permanent block")
	} else {
		s.auditLog(r, "block_ip", res.IP, "manual block 24h")
	}
	reply := operatorActionReply(res)
	reply["permanent"] = permanent
	reply["actions"] = actions
	writeOK(w, reply)
}

// lockThreatActions serializes operator actions. The returned unlock may be
// called more than once: a handler defers it and also calls it before slow
// work that must not hold up the other actions.
func (s *Server) lockThreatActions() (unlock func()) {
	mu := blockop.ActionMutex()
	mu.Lock()
	return sync.OnceFunc(mu.Unlock)
}

// POST /api/v1/threat/clear-ip - unblock + clear from all DBs without whitelisting.
// For dynamic IP customers: one-time cleanup, IP can be re-blocked later.
// ipRelease says how releaseIP lets an address go. The zero value unblocks
// and forgets it without allowing it (Unblock & Clear).
type ipRelease struct {
	allow  releaseAllowMode
	ttl    time.Duration // for releaseTempAllow
	reason string        // firewall allow rule comment
	bulk   *whitelistPriorState
}

type releaseAllowMode int

const (
	releaseNoAllow releaseAllowMode = iota
	releaseAllow
	releaseTempAllow
)

// releaseIP lets one address go as releaseIPLocked does and then flushes its
// cPHulk login history, outside the action lock.
func (s *Server) releaseIP(ip string, rel ipRelease) ([]string, firewall.PendingAudit, error) {
	unlock := s.lockThreatActions()
	defer unlock()
	var pending firewall.PendingAudit
	actions, _, err := s.releaseIPLocked(ip, rel, &pending)
	unlock()
	if flushCphulk(ip) == nil {
		actions = append(actions, "flushed cPanel login history")
	}
	return actions, pending, err
}

// releaseIPLocked is the shared tail of whitelist, temporary whitelist, clear
// and bulk whitelist: unblock the address in the firewall, allow it as rel says,
// drop it from the threat database's permanent list (whitelisting it there
// too when allowed), and forget it in the attack database, all inside the
// netblock-history lock so the history cleanup is one operator action with
// the firewall change. The bool distinguishes a completed release with a
// cleanup error from a failed release. Only completed releases get undo.
// The caller holds the operator lock and flushes cPHulk's login history
// after releasing it.
func (s *Server) releaseIPLocked(ip string, rel ipRelease, pending *firewall.PendingAudit) ([]string, bool, error) {
	var actions []string
	var failures []error
	hours := int(rel.ttl / time.Hour)
	err := checks.ForgetNetblockHistory(s.cfg.StatePath, ip, func() bool {
		if rel.bulk != nil {
			if err := s.bulkWhitelistIP(ip, rel.bulk, pending); err != nil {
				failures = append(failures, err)
				return false
			}
		} else if s.blocker != nil {
			if err := pending.Settle(s.blocker.UnblockIP(ip)); err == nil {
				actions = append(actions, "unblocked from firewall")
			} else {
				failures = append(failures, fmt.Errorf("unblock firewall: %w", err))
			}
			switch rel.allow {
			case releaseAllow:
				if allower, ok := s.blocker.(ipAllower); ok {
					if err := pending.Settle(allower.AllowIP(ip, rel.reason, firewall.SourceWhitelist)); err == nil {
						actions = append(actions, "added to firewall allow list")
					} else {
						failures = append(failures, fmt.Errorf("allow in firewall: %w", err))
					}
				}
			case releaseTempAllow:
				if allower, ok := s.blocker.(ipTempAllower); ok {
					if err := pending.Settle(allower.TempAllowIP(ip, rel.reason, firewall.SourceWhitelist, rel.ttl)); err == nil {
						actions = append(actions, fmt.Sprintf("temp allowed in firewall for %dh", hours))
					} else {
						failures = append(failures, fmt.Errorf("temporarily allow in firewall: %w", err))
					}
				}
			}
		}
		if tdb := checks.GetThreatDB(); tdb != nil && rel.bulk == nil {
			tdb.RemovePermanent(ip)
			switch rel.allow {
			case releaseAllow:
				tdb.AddWhitelist(ip)
				actions = append(actions, "removed from threat DB, added to whitelist")
			case releaseTempAllow:
				tdb.TempWhitelist(ip, rel.ttl)
				actions = append(actions, fmt.Sprintf("temp whitelisted for %dh", hours))
			default:
				actions = append(actions, "removed from threat DB")
			}
		}
		if adb := attackdb.Global(); adb != nil {
			// Historical imports can retain equivalent address spellings.
			adb.ForgetIP(net.ParseIP(ip))
			actions = append(actions, "removed from attack DB")
		}
		return true
	})
	applied := len(failures) == 0
	if !applied && rel.bulk != nil {
		return actions, false, errors.Join(failures...)
	}
	if err == nil {
		actions = append(actions, "removed from subnet block history")
	} else {
		failures = append(failures, fmt.Errorf("subnet history cleanup failed: %w", err))
	}
	return actions, applied, errors.Join(failures...)
}

func (s *Server) apiThreatClearIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "IP is required", http.StatusBadRequest)
		return
	}
	parsedIP, err := parseRecordedIP(req.IP)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Every downstream key (firewall, threat DB, attack DB, audit) uses the
	// canonical form; a padded or upper-case spelling validated but then
	// matched nothing and still answered 200.
	req.IP = parsedIP.String()

	actions, pending, releaseErr := s.releaseIP(req.IP, ipRelease{})

	s.auditLog(r, "clear_ip", req.IP, "unblock & clear")
	if releaseErr != nil {
		writeFirewallActionError(w, "IP action incomplete: "+releaseErr.Error(), pending)
		return
	}
	writeOK(w, withAuditWarning(map[string]interface{}{
		"ip":      req.IP,
		"actions": actions,
	}, pending))
}

// POST /api/v1/threat/temp-whitelist-ip - whitelist for a specified duration.
func (s *Server) apiThreatTempWhitelistIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP    string `json:"ip"`
		Hours int    `json:"hours"` // default 24
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "IP is required", http.StatusBadRequest)
		return
	}
	parsedIP, err := parseAllowIP(req.IP)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Every downstream key (firewall, threat DB, attack DB, audit) uses the
	// canonical form; a padded or upper-case spelling validated but then
	// matched nothing and still answered 200.
	req.IP = parsedIP.String()
	if req.Hours <= 0 {
		req.Hours = 24
	}
	if req.Hours > 168 { // max 7 days
		req.Hours = 168
	}

	ttl := time.Duration(req.Hours) * time.Hour
	actions, pending, releaseErr := s.releaseIP(req.IP, ipRelease{allow: releaseTempAllow, ttl: ttl, reason: "CSM temp whitelist"})

	s.auditLog(r, "temp_whitelist_ip", req.IP, fmt.Sprintf("%dh temp whitelist", req.Hours))
	if releaseErr != nil {
		writeFirewallActionError(w, "IP action incomplete: "+releaseErr.Error(), pending)
		return
	}
	writeOK(w, withAuditWarning(map[string]interface{}{
		"ip":               req.IP,
		"duration_seconds": ttl.Seconds(),
		"actions":          actions,
	}, pending))
}

// whitelistPriorState holds what an address had before a whitelist, for its
// undo: blocks, allow rules, and whitelist entries with their end (a zero time
// is permanent).
type whitelistPriorState struct {
	blocks    map[string]firewall.BlockedEntry
	allows    map[string][]firewall.AllowedEntry
	whitelist map[string]time.Time
	threats   map[string]time.Time
}

func (prior *whitelistPriorState) allowChange(ip string) (before *firewall.AllowedEntry, after []firewall.AllowedEntry) {
	after = []firewall.AllowedEntry{{IP: ip, Reason: bulkWhitelistReason, Source: firewall.SourceWhitelist}}
	for _, entry := range prior.allows[ip] {
		if entry.Source == firewall.SourceWhitelist {
			before = &entry
		} else {
			after = append(after, entry)
		}
	}
	return before, after
}

func (s *Server) bulkWhitelistIP(ip string, prior *whitelistPriorState, pending *firewall.PendingAudit) error {
	if err := checkThreat(ip, prior.threats); err != nil {
		return err
	}
	if err := s.applyBulkAllow(ip, prior, pending); err != nil {
		return fmt.Errorf("allow in firewall: %w", err)
	}
	tdb := checks.GetThreatDB()
	if tdb == nil {
		return nil
	}
	sdb := store.Global()
	if sdb == nil {
		// The flat-file fallback has no evidence generations or undo log.
		tdb.RemovePermanent(ip)
		tdb.AddWhitelist(ip)
		return nil
	}
	change := store.ThreatChange{
		ExpectedAt: snapshotTime(prior.threats, ip),
		Whitelist:  &store.WhitelistChange{Before: snapshotTime(prior.whitelist, ip), After: &time.Time{}},
	}
	err := tdb.ApplyThreatChange(sdb, ip, change)
	if err == nil || s.blocker == nil {
		return err
	}

	// Undo only the firewall changes we made. A subsequent firewall
	// decision takes precedence even if the evidence write failed.
	before, after := prior.allowChange(ip)
	payload := undoPayloadIPs{BlockSnapshot: true, ExpectedAllows: map[string][]firewall.AllowedEntry{ip: after}}
	if undoErr := pending.Settle(s.restoreWhitelistAllow(ip, payload, before)); undoErr != nil {
		return fmt.Errorf("%w (restoring allow: %w)", err, undoErr)
	}
	if block := unexpiredBlock(prior.blocks, ip); block != nil {
		if undoErr := pending.Settle(s.restoreBlock(ip, nil, block)); undoErr != nil {
			return fmt.Errorf("%w (restoring block: %w)", err, undoErr)
		}
	}
	return err
}

// The daemon can change an address while earlier members of the batch are
// being handled. Use the same conditional mutations as undo so the snapshot
// we save is exactly the state we replaced.
func (s *Server) applyBulkAllow(ip string, prior *whitelistPriorState, pending *firewall.PendingAudit) error {
	if s.blocker == nil {
		return nil
	}
	before := blockPointer(prior.blocks, ip)
	guarded, ok := s.blocker.(allowRestorer)
	if before != nil || !ok {
		if err := pending.Settle(s.restoreBlock(ip, before, nil)); err != nil {
			return err
		}
	}
	var err error
	if ok {
		rule := firewall.AllowedEntry{IP: ip, Reason: bulkWhitelistReason, Source: firewall.SourceWhitelist}
		err = guarded.RestoreAllowIfUnchanged(ip, rule.Source, prior.allows[ip], &rule)
	} else if allower, available := s.blocker.(ipAllower); available {
		err = allower.AllowIP(ip, bulkWhitelistReason, firewall.SourceWhitelist)
	}
	if err = pending.Settle(err); err != nil {
		if block := unexpiredBlock(prior.blocks, ip); block != nil {
			if restoreErr := pending.Settle(s.restoreBlock(ip, nil, block)); restoreErr != nil {
				return fmt.Errorf("%w (restoring block: %w)", err, restoreErr)
			}
		}
	}
	return err
}

func (s *Server) whitelistPriorState(ips []string) (whitelistPriorState, error) {
	prior := whitelistPriorState{allows: make(map[string][]firewall.AllowedEntry)}
	if s.blocker != nil {
		state, err := firewall.LoadState(s.cfg.StatePath)
		if err != nil {
			return prior, err
		}
		prior.blocks = blocksByIP(state)
		for _, entry := range state.Allowed {
			if ip := net.ParseIP(entry.IP); ip != nil {
				prior.allows[ip.String()] = append(prior.allows[ip.String()], entry)
			}
		}
	}
	prior.whitelist = whitelistDeadlines()
	prior.threats = make(map[string]time.Time)
	if db := store.Global(); db != nil {
		for _, ip := range ips {
			entry, found, err := db.ReadPermanentBlock(ip)
			if err != nil {
				return prior, fmt.Errorf("read threat evidence for %s: %w", ip, err)
			}
			if found && !entry.Expired(time.Now()) {
				prior.threats[ip] = entry.BlockedAt
			}
		}
	}
	return prior, nil
}

// whitelistDeadlines returns the end of each whitelist entry; a zero time is
// permanent.
func whitelistDeadlines() map[string]time.Time {
	ends := make(map[string]time.Time)
	if tdb := checks.GetThreatDB(); tdb != nil {
		for _, entry := range tdb.WhitelistedIPs() {
			switch {
			case entry.Permanent:
				ends[entry.IP] = time.Time{}
			case entry.ExpiresAt != nil:
				ends[entry.IP] = *entry.ExpiresAt
			}
		}
	}
	return ends
}

// threatBulkActionMax bounds the addresses one bulk threat action changes. Each
// request returns one undo token, so the UI refuses larger selections instead
// of splitting them.
const threatBulkActionMax = 100

// POST /api/v1/threat/bulk-action - block or whitelist multiple IPs at once.
func (s *Server) apiThreatBulkAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IPs    []string `json:"ips"`
		Action string   `json:"action"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil {
		writeJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if len(req.IPs) == 0 || len(req.IPs) > threatBulkActionMax {
		writeJSONError(w, fmt.Sprintf("IPs must be 1-%d items", threatBulkActionMax), http.StatusBadRequest)
		return
	}
	blockAction := req.Action == "block" || req.Action == "block_permanent"
	if !blockAction && req.Action != "whitelist" {
		writeJSONError(w, "Action must be 'block', 'block_permanent' or 'whitelist'", http.StatusBadRequest)
		return
	}
	ips := make([]string, 0, len(req.IPs))
	seen := make(map[string]bool, len(req.IPs))
	var warnings []string
	parseIP := parseAllowIP
	if blockAction {
		parseIP = parseAndValidateIP
	}
	for _, ipStr := range req.IPs {
		parsedIP, err := parseIP(ipStr)
		if err != nil {
			warnings = append(warnings, ipStr+": "+err.Error())
			continue
		}
		ipStr = parsedIP.String()
		if seen[ipStr] {
			continue
		}
		seen[ipStr] = true
		ips = append(ips, ipStr)
	}

	if blockAction && s.blocker == nil {
		writeJSONError(w, "firewall engine not available", http.StatusServiceUnavailable)
		return
	}
	unlock := s.lockThreatActions()
	defer unlock()
	// Permanence follows the operator action, never a per-IP request field.
	permanent := req.Action == "block_permanent"
	blockReason := bulkBlockReason
	blockTTL := manualBlockTTL
	if permanent {
		blockReason = bulkPermanentBlockReason
		blockTTL = 0
	}

	priorBlocks := make(map[string]firewall.BlockedEntry)
	expectedBlocks := make(map[string]firewall.BlockedEntry)
	var priorState whitelistPriorState
	if !blockAction {
		var err error
		if priorState, err = s.whitelistPriorState(ips); err != nil {
			unlock()
			writeJSONError(w, "Read firewall state: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	priorAllows := make(map[string]firewall.AllowedEntry)
	expectedAllows := make(map[string][]firewall.AllowedEntry)
	priorWhitelist := make(map[string]time.Time)
	count := 0
	succeeded := make([]string, 0, len(req.IPs))
	var removedThreats []undoThreatRow
	var undoFailures []error
	var pending firewall.PendingAudit
	var snapshotErr error
	expectedThreats := make(map[string]time.Time)
	for _, ipStr := range ips {
		switch {
		case blockAction:
			// Mirror the single-IP block flow.
			// Operator-initiated bulk block: bypass auto_response.dry_run gate.
			snapshot, err := s.blockIPForUndo(ipStr, blockReason, blockTTL, &pending)
			if err != nil {
				warnings = append(warnings, ipStr+": "+err.Error())
				continue
			}
			if snapshot.readErr != nil && snapshotErr == nil {
				snapshotErr = fmt.Errorf("read firewall state for %s: %w", ipStr, snapshot.readErr)
			}
			if snapshot.before != nil {
				priorBlocks[ipStr] = *snapshot.before
			}
			if snapshot.after != nil {
				expectedBlocks[ipStr] = *snapshot.after
			}
			if err := invalidateIPUndo(ipStr); err != nil {
				undoFailures = append(undoFailures, err)
			}
			// Capture whatever evidence is already on file so the undo
			// restores it instead of dropping an older permanent row this
			// block did not create.
			if row, ok := captureUndoThreatRow(ipStr, false); ok {
				removedThreats = append(removedThreats, row)
			}
			if tdb := checks.GetThreatDB(); tdb != nil {
				if permanent {
					tdb.AddPermanent(ipStr, blockReason)
				} else {
					tdb.AddOperatorTemporary(ipStr, blockReason, blockTTL)
				}
			}
			if db := store.Global(); db != nil {
				if entry, found := db.GetPermanentBlock(ipStr); found && !entry.Expired(time.Now()) {
					expectedThreats[ipStr] = entry.BlockedAt
				}
			}
			if adb := attackdb.Global(); adb != nil {
				adb.MarkBlocked(ipStr)
			}
			succeeded = append(succeeded, ipStr)
			count++

		default:
			// Capture the live threat row before dropping it so an undo can
			// restore it exactly, preserving source/expiry, instead of
			// leaving a whitelisted attacker with no threat record.
			row, hadThreat := captureUndoThreatRow(ipStr, false)
			_, applied, err := s.releaseIPLocked(ipStr, ipRelease{allow: releaseAllow, bulk: &priorState}, &pending)
			if err != nil {
				warnings = append(warnings, ipStr+": "+err.Error())
			}
			if !applied {
				continue
			}
			if hadThreat {
				removedThreats = append(removedThreats, row)
			}
			if entry, ok := priorState.blocks[ipStr]; ok {
				priorBlocks[ipStr] = entry
			}
			// Name the rule the whitelist wrote instead of reading it back: a
			// change made since then must not count as part of the whitelist.
			before, after := priorState.allowChange(ipStr)
			expectedAllows[ipStr] = after
			if before != nil {
				priorAllows[ipStr] = *before
			}
			if until, ok := priorState.whitelist[ipStr]; ok {
				priorWhitelist[ipStr] = until
			}
			if s.blocker != nil {
				if warning := s.coveringSubnetWarning(ipStr); warning != "" {
					warnings = append(warnings, ipStr+": "+warning)
				}
			}
			succeeded = append(succeeded, ipStr)
			count++
		}
	}

	var undoToken string
	// The token covers the whole batch. Without every snapshot an undo
	// could mistake a later firewall decision for the one we just made.
	if snapshotErr != nil {
		warnings = append(warnings, "undo unavailable: "+snapshotErr.Error())
	} else if count > 0 {
		inverse := undoInverseThreatBlock
		summary := fmt.Sprintf("Blocked %d IPs", count)
		action := "threat_bulk_block"
		switch {
		case permanent:
			summary = fmt.Sprintf("Permanently blocked %d IPs", count)
			action = "threat_bulk_block_permanent"
		case !blockAction:
			inverse = undoInverseThreatWhitelist
			summary = fmt.Sprintf("Whitelisted %d IPs", count)
			action = "threat_bulk_whitelist"
		}
		var err error
		undoToken, err = s.appendUndoEntry(r, action, inverse, summary,
			undoPayloadIPs{
				IPs: succeeded, BlockSnapshot: true,
				RestoreThreats: removedThreats, ExpectedThreats: expectedThreats,
				RestoreBlocks: priorBlocks, ExpectedBlocks: expectedBlocks,
				RestoreAllows: priorAllows, ExpectedAllows: expectedAllows,
				RestoreWhitelist: priorWhitelist,
			})
		if err != nil {
			undoFailures = append(undoFailures, err)
		}
	}
	unlock()
	logRecordFailures(undoFailures...)
	auditDetail := ""
	if blockAction {
		auditDetail = "24h block"
		if permanent {
			auditDetail = "permanent block"
		}
		auditDetail += ": "
	}
	auditDetail += strings.Join(succeeded, ", ")
	s.auditLog(r, "threat_bulk_"+req.Action, fmt.Sprintf("%d IPs", count), auditDetail)
	if !blockAction {
		_ = flushCphulkIPs(succeeded) // best effort
	}

	if warnings == nil {
		warnings = []string{}
	}
	fields := map[string]interface{}{
		"count":     count,
		"permanent": permanent,
		"warnings":  warnings,
	}
	// Only the address failures belong in the error. A rollback can have
	// applied even when no requested action completed.
	if pending {
		fields["warnings"] = append(warnings, blockop.BatchAuditPendingWarning)
	}
	if count == 0 {
		// No address completed: an error, with each address's reason.
		msg := "No address action completed"
		if len(warnings) > 0 {
			msg += ": " + strings.Join(warnings, "; ")
		}
		fields["error"] = msg
		writeJSONStatus(w, http.StatusUnprocessableEntity, fields)
		return
	}
	if undoToken != "" {
		fields["undo_token"] = undoToken
	}
	writeOK(w, fields)
}

// writeJSON is defined in api.go
