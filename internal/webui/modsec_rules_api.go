package webui

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

func validateModSecDisabledRules(allRules []modsec.Rule, disabled []int) error {
	knownIDs := make(map[int]bool)
	counterIDs := make(map[int]bool)
	for _, rule := range allRules {
		knownIDs[rule.ID] = true
		if rule.IsCounter {
			counterIDs[rule.ID] = true
		}
	}
	for _, id := range disabled {
		if !knownIDs[id] {
			return fmt.Errorf("rule ID %d is not a known CSM rule", id)
		}
		if counterIDs[id] {
			return fmt.Errorf("rule ID %d is a protected bookkeeping rule", id)
		}
	}
	return nil
}

func (s *Server) handleModSecRules(w http.ResponseWriter, r *http.Request) {
	s.renderTemplate(w, r, "modsec-rules.html", map[string]string{
		"Hostname": s.cfg.Hostname,
	})
}

// modSecPaths returns the operator's modsec settings, completed with where CSM
// installs its rules on this host. installed reports whether the rules file is
// that default.
func (s *Server) modSecPaths() (paths modsec.Paths, installed bool) {
	cfg, info := s.liveCfg().ModSec, platform.Detect()
	own, ok := modsec.DefaultPaths(info)
	paths = modsec.Resolve(info, cfg.RulesFile, cfg.OverridesFile, cfg.ReloadCommand)
	return paths, ok && paths.Rules == own.Rules
}

// GET /api/v1/modsec/rules - list all CSM rules with status
func (s *Server) apiModSecRules(w http.ResponseWriter, _ *http.Request) {
	paths, installed := s.modSecPaths()

	// Without a default for this host, the operator has to set all three.
	var missing []string
	if paths.Rules == "" {
		missing = append(missing, "rules_file")
	}
	if paths.Overrides == "" {
		missing = append(missing, "overrides_file")
	}
	if paths.Reload == "" {
		missing = append(missing, "reload_command")
	}
	if len(missing) > 0 {
		writeItems(w, []struct{}{}, map[string]interface{}{
			"total":      0,
			"configured": false,
			"missing":    missing,
		})
		return
	}

	// Parse rules from config file
	allRules, err := modsec.ParseRulesFile(paths.Rules)
	if installed && errors.Is(err, os.ErrNotExist) {
		writeItems(w, []struct{}{}, map[string]interface{}{
			"total":      0,
			"configured": false,
			"missing":    []string{},
			"reason":     "The CSM rules are not installed on this server. CSM installs them when ModSecurity is in use; csm doctor shows what it found.",
		})
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "modsec: parse rules failed: %v\n", err)
		writeJSONError(w, "Failed to parse rules file", http.StatusInternalServerError)
		return
	}

	// Read disabled IDs from overrides file
	disabledIDs, err := modsec.ReadOverrides(paths.Overrides)
	if err != nil {
		writeJSONError(w, "Failed to read disabled rules", http.StatusInternalServerError)
		return
	}
	disabledSet := make(map[int]bool)
	for _, id := range disabledIDs {
		disabledSet[id] = true
	}

	// Read escalation exclusions and hit counts from store
	var noEscalate map[int]bool
	var hits map[int]store.RuleHitStats
	if db := store.Global(); db != nil {
		noEscalate, err = db.GetModSecNoEscalateRules()
		if err != nil {
			writeJSONError(w, "Failed to read escalation exclusions", http.StatusInternalServerError)
			return
		}
		hits = db.GetModSecRuleHits()
	}

	// Build response - filter out counter rules
	type ruleView struct {
		ID          int       `json:"id"`
		Description string    `json:"description"`
		Action      string    `json:"action"`
		StatusCode  int       `json:"status_code"`
		Phase       int       `json:"phase"`
		Enabled     bool      `json:"enabled"`
		Escalate    bool      `json:"escalate"`
		Hits24h     int       `json:"hits_24h"`
		LastHit     time.Time `json:"last_hit,omitzero"`
	}

	var rules []ruleView
	for _, r := range allRules {
		if r.IsCounter {
			continue // hide bookkeeping rules
		}
		rv := ruleView{
			ID:          r.ID,
			Description: r.Description,
			Action:      r.Action,
			StatusCode:  r.StatusCode,
			Phase:       r.Phase,
			Enabled:     !disabledSet[r.ID],
			Escalate:    !noEscalate[r.ID],
		}
		if h, ok := hits[r.ID]; ok {
			rv.Hits24h = h.Hits
			rv.LastHit = h.LastHit.UTC()
		}
		rules = append(rules, rv)
	}

	active := 0
	for _, r := range rules {
		if r.Enabled {
			active++
		}
	}

	writeItems(w, rules, map[string]interface{}{
		"total":      len(rules),
		"active":     active,
		"disabled":   disabledIDs,
		"configured": true,
	})
}

// POST /api/v1/modsec/rules/apply - write overrides and reload
func (s *Server) apiModSecRulesApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Serialize apply operations - the write+reload+rollback sequence
	// must not interleave with concurrent applies.
	s.modSecApplyMu.Lock()
	defer s.modSecApplyMu.Unlock()

	paths, installed := s.modSecPaths()
	if paths.Rules == "" || paths.Overrides == "" || paths.Reload == "" {
		writeJSONError(w, "ModSecurity not configured", http.StatusBadRequest)
		return
	}

	// Disabled is the whole list. Disable and Enable change only the named
	// rules, so a rule switched elsewhere in the meantime keeps its state.
	var req struct {
		Disabled []int `json:"disabled"`
		Disable  []int `json:"disable"`
		Enable   []int `json:"enable"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil {
		writeJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	partial := req.Disable != nil || req.Enable != nil
	if partial && req.Disabled != nil {
		writeJSONError(w, "Send either disabled, or disable and enable", http.StatusBadRequest)
		return
	}

	lock, err := modsec.LockConfig(paths.Rules)
	if err != nil {
		writeJSONError(w, "Failed to lock ModSecurity configuration", http.StatusInternalServerError)
		return
	}
	defer lock.Close()
	if installed && !platform.Detect().IsCPanel() {
		if err = webserver.ValidateModSecFiles(paths); err != nil {
			writeJSONError(w, "Cannot verify managed ModSecurity files", http.StatusConflict)
			return
		}
	}

	// Validate: only allow disabling known CSM rule IDs from the parsed rules file
	allRules, err := modsec.ParseRulesFile(paths.Rules)
	if err != nil {
		fmt.Fprintf(os.Stderr, "modsec: parse rules failed: %v\n", err)
		writeJSONError(w, "Failed to parse rules file", http.StatusInternalServerError)
		return
	}
	for _, list := range []*[]int{&req.Disabled, &req.Disable, &req.Enable} {
		for i, id := range *list {
			(*list)[i] = modsec.CanonicalRuleID(id)
		}
		slices.Sort(*list)
		*list = slices.Compact(*list)
		if err = validateModSecDisabledRules(allRules, *list); err != nil {
			writeJSONError(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	for _, id := range req.Disable {
		if slices.Contains(req.Enable, id) {
			writeJSONError(w, fmt.Sprintf("rule ID %d is in both disable and enable", id), http.StatusBadRequest)
			return
		}
	}

	previous, err := modsec.ReadOverrideFile(paths.Overrides)
	if err != nil {
		writeJSONError(w, "Failed to read disabled rules", http.StatusInternalServerError)
		return
	}
	// The UI only submits visible rules. Keep settings for rules absent
	// from this installation so a rollback cannot silently enable them.
	visible := func(id int) bool {
		return slices.ContainsFunc(allRules, func(r modsec.Rule) bool { return r.ID == id && !r.IsCounter })
	}
	if partial {
		req.Disabled = slices.Clone(req.Disable)
		for _, id := range previous.Disabled {
			if visible(id) && !slices.Contains(req.Enable, id) {
				req.Disabled = append(req.Disabled, id)
			}
		}
		slices.Sort(req.Disabled)
		req.Disabled = slices.Compact(req.Disabled)
	}
	disabled := slices.Clone(req.Disabled)
	for _, id := range previous.Disabled {
		if !visible(id) {
			disabled = append(disabled, id)
		}
	}
	var undo func() error
	if installed && platform.Detect().IsCPanel() {
		undo, err = checks.ApplyUserConfOverrides(paths.Rules, previous, disabled)
	} else {
		next := previous.Render(modsec.OverrideIDs(allRules, disabled))
		err = modsec.ReplaceOverrides(paths.Overrides, previous.Raw, next)
		undo = func() error { return modsec.ReplaceOverrides(paths.Overrides, next, previous.Raw) }
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "modsec: write overrides failed: %v\n", err)
		writeJSONError(w, "Failed to write overrides", http.StatusInternalServerError)
		return
	}

	// Reload web server
	output, reloadErr := modsec.Reload(paths.Reload)
	if reloadErr != nil {
		// Rollback on failure
		rollbackErr := undo()
		outcome := "Web server reload failed, changes rolled back"
		if rollbackErr != nil {
			outcome = "Web server reload failed; rollback failed, check the overrides before reloading"
			fmt.Fprintf(os.Stderr, "modsec: rollback failed: %v\n", rollbackErr)
		}
		fmt.Fprintf(os.Stderr, "modsec: reload failed: %v\noutput: %s\n", reloadErr, output)
		// Truncate output for client - may contain sensitive system paths
		clientOutput := output
		if len(clientOutput) > 500 {
			clientOutput = clientOutput[:500] + "... (truncated)"
		}
		s.auditLog(r, "modsec_rules_apply_failed", "overrides", outcome)
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
			"error":         outcome,
			"reload_output": clientOutput,
			"rolled_back":   rollbackErr == nil,
		})
		return
	}

	s.auditLog(r, "modsec_rules_apply", "overrides", fmt.Sprintf("disabled rules: %v", req.Disabled))
	writeOK(w, map[string]interface{}{
		"disabled_count": len(req.Disabled),
	})
}

// GET  /api/v1/modsec/rules/escalation - rule IDs excluded from escalation
// POST /api/v1/modsec/rules/escalation - toggle escalation for a single rule
func (s *Server) apiModSecRulesEscalation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	db := store.Global()
	if db == nil {
		writeJSONError(w, "Store not available", http.StatusInternalServerError)
		return
	}
	if r.Method == http.MethodGet {
		rules, err := db.GetModSecNoEscalateRules()
		if err != nil {
			writeJSONError(w, "Failed to read escalation exclusions", http.StatusInternalServerError)
			return
		}
		ids := []int{}
		for id := range rules {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		writeAll(w, ids)
		return
	}
	var req struct {
		RuleID   int  `json:"rule_id"`
		Escalate bool `json:"escalate"`
	}
	if err := decodeJSONBodyLimited(w, r, 4*1024, &req); err != nil {
		writeJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if !modsec.IsCSMRule(req.RuleID) {
		writeJSONError(w, "Rule ID must be a CSM custom rule (9900000-9900999)", http.StatusBadRequest)
		return
	}

	req.RuleID = modsec.CanonicalRuleID(req.RuleID)
	var err error
	if req.Escalate {
		err = db.RemoveModSecNoEscalateRule(req.RuleID)
	} else {
		err = db.AddModSecNoEscalateRule(req.RuleID)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "modsec: escalation update failed: %v\n", err)
		writeJSONError(w, "Failed to update escalation setting", http.StatusInternalServerError)
		return
	}

	setting := "escalation off"
	if req.Escalate {
		setting = "escalation on"
	}
	s.auditLog(r, "modsec_rule_escalation", strconv.Itoa(req.RuleID), setting)
	writeOK(w, map[string]interface{}{"rule_id": req.RuleID, "escalate": req.Escalate})
}
