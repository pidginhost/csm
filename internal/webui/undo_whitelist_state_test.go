package webui

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// stateBlocker keeps blocks and allows in the state file, one allow per
// address and source, as the firewall engine does.
type stateBlocker struct {
	t         *testing.T
	statePath string
	fail      error
}

func (b *stateBlocker) change(fn func(*firewall.FirewallState)) error {
	if b.fail != nil {
		return b.fail
	}
	st, err := firewall.LoadState(b.statePath)
	if err != nil {
		return err
	}
	fn(st)
	writeFirewallState(b.t, b.statePath, *st)
	return nil
}

func (b *stateBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	return b.change(func(st *firewall.FirewallState) {
		entry := firewall.BlockedEntry{IP: ip, Reason: reason, Source: firewall.SourceWebUI, BlockedAt: time.Now()}
		if ttl > 0 {
			entry.ExpiresAt = time.Now().Add(ttl)
		}
		st.Blocked = append(st.Blocked, entry)
	})
}

func (b *stateBlocker) UnblockIP(ip string) error {
	return b.change(func(st *firewall.FirewallState) {
		kept := st.Blocked[:0]
		for _, e := range st.Blocked {
			if e.IP != ip {
				kept = append(kept, e)
			}
		}
		st.Blocked = kept
	})
}

func (b *stateBlocker) dropAllow(ip string, match func(firewall.AllowedEntry) bool) error {
	return b.change(func(st *firewall.FirewallState) {
		kept := st.Allowed[:0]
		for _, e := range st.Allowed {
			if e.IP != ip || !match(e) {
				kept = append(kept, e)
			}
		}
		st.Allowed = kept
	})
}

func (b *stateBlocker) AllowIP(ip, reason, source string) error {
	return b.TempAllowIP(ip, reason, source, 0)
}

func (b *stateBlocker) TempAllowIP(ip, reason, source string, ttl time.Duration) error {
	if err := b.RemoveAllowIPBySource(ip, source); err != nil {
		return err
	}
	if err := b.UnblockIP(ip); err != nil {
		return err
	}
	return b.change(func(st *firewall.FirewallState) {
		entry := firewall.AllowedEntry{IP: ip, Reason: reason, Source: source}
		if ttl > 0 {
			entry.ExpiresAt = time.Now().Add(ttl)
		}
		st.Allowed = append(st.Allowed, entry)
	})
}

func (b *stateBlocker) RemoveAllowIP(ip string) error {
	return b.dropAllow(ip, func(firewall.AllowedEntry) bool { return true })
}

func (b *stateBlocker) RemoveAllowIPBySource(ip, source string) error {
	return b.dropAllow(ip, func(e firewall.AllowedEntry) bool { return e.Source == source })
}

func (b *stateBlocker) RestoreAllowIfUnchanged(ip, source string, expected []firewall.AllowedEntry, prior *firewall.AllowedEntry) error {
	st := b.state()
	switch {
	case slices.ContainsFunc(st.Blocked, func(e firewall.BlockedEntry) bool { return e.IP == ip }):
		return firewall.ErrBlockChanged
	case !st.AllowsUnchanged(ip, expected, time.Now()):
		return firewall.ErrAllowChanged
	case prior == nil:
		return b.RemoveAllowIPBySource(ip, source)
	case prior.ExpiresAt.IsZero():
		return b.AllowIP(ip, prior.Reason, source)
	}
	return b.TempAllowIP(ip, prior.Reason, source, time.Until(prior.ExpiresAt))
}

func (b *stateBlocker) state() firewall.FirewallState {
	b.t.Helper()
	st, err := firewall.LoadState(b.statePath)
	if err != nil {
		b.t.Fatal(err)
	}
	return *st
}

func newStateBlockerServer(t *testing.T, st firewall.FirewallState) (*Server, *stateBlocker) {
	t.Helper()
	s := newTestServerWithBbolt(t, "tok")
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	b := &stateBlocker{t: t, statePath: s.cfg.StatePath}
	writeFirewallState(t, b.statePath, st)
	s.blocker = b
	return s, b
}

func runUndoStatus(t *testing.T, s *Server, token string) (int, undoRunResponse, string) {
	t.Helper()
	body, err := json.Marshal(undoRunRequest{ID: token})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	var resp undoRunResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return rec.Code, resp, rec.Body.String()
}

// Undoing a bulk whitelist puts each address back as it was: blocked ones
// stay blocked, and ones already allowed or whitelisted stay so.
func TestUndoBulkWhitelistRestoresEachPriorState(t *testing.T) {
	const (
		permanent = "203.0.113.7"
		timed     = "203.0.113.8"
		office    = "203.0.113.9"
		operator  = "203.0.113.10"
		temporary = "203.0.113.11"
		unknown   = "203.0.113.12"
	)
	until := time.Now().Add(3 * time.Hour).Truncate(time.Second)
	s, b := newStateBlockerServer(t, firewall.FirewallState{
		Blocked: []firewall.BlockedEntry{
			{IP: permanent, Reason: "operator block", Source: firewall.SourceWebUI, BlockedAt: time.Now()},
			{IP: timed, Reason: "timed block", Source: firewall.SourceWebUI, BlockedAt: time.Now(), ExpiresAt: until},
		},
		Allowed: []firewall.AllowedEntry{
			{IP: office, Reason: "office", Source: firewall.SourceWhitelist},
			{IP: operator, Reason: "partner", Source: firewall.SourceCLI},
			{IP: temporary, Reason: "visitor", Source: firewall.SourceWhitelist, ExpiresAt: until},
		},
	})
	tdb := checks.GetThreatDB()
	tdb.AddWhitelist(office)
	tdb.TempWhitelist(temporary, time.Until(until))

	runUndo(t, s, runBulkWhitelist(t, s, []string{permanent, timed, office, operator, temporary, unknown}))

	st := b.state()
	blocked := map[string]firewall.BlockedEntry{}
	for _, e := range st.Blocked {
		blocked[e.IP] = e
	}
	if e, ok := blocked[permanent]; !ok || !e.ExpiresAt.IsZero() || e.Reason != "operator block" {
		t.Errorf("permanent block not restored: %+v", e)
	}
	if e, ok := blocked[timed]; !ok || e.ExpiresAt.Sub(until).Abs() > 2*time.Second {
		t.Errorf("timed block not restored to its deadline: %+v", e)
	}
	if len(blocked) != 2 {
		t.Errorf("blocked after undo: %v", blocked)
	}

	allowed := map[string]firewall.AllowedEntry{}
	for _, e := range st.Allowed {
		allowed[e.IP+"/"+e.Source] = e
	}
	if e := allowed[office+"/"+firewall.SourceWhitelist]; e.Reason != "office" || !e.ExpiresAt.IsZero() {
		t.Errorf("older whitelist allow rule not restored: %+v", e)
	}
	if e := allowed[operator+"/"+firewall.SourceCLI]; e.Reason != "partner" {
		t.Errorf("operator allow rule removed: %v", st.Allowed)
	}
	if e := allowed[temporary+"/"+firewall.SourceWhitelist]; e.Reason != "visitor" || e.ExpiresAt.Sub(until).Abs() > 2*time.Second {
		t.Errorf("temporary allow rule not restored: %+v", e)
	}
	if len(allowed) != 3 {
		t.Errorf("allowed after undo: %v", st.Allowed)
	}

	listed := map[string]checks.WhitelistIP{}
	for _, w := range tdb.WhitelistedIPs() {
		listed[w.IP] = w
	}
	if !listed[office].Permanent {
		t.Error("older whitelist entry removed")
	}
	if w := listed[temporary]; w.ExpiresAt == nil || w.ExpiresAt.Sub(until).Abs() > 2*time.Second {
		t.Errorf("temporary whitelist entry not restored: %+v", w)
	}
	if len(listed) != 2 {
		t.Errorf("whitelisted after undo: %v", listed)
	}
}

// A block that lapsed between the action and its undo stays gone.
func TestUndoBulkWhitelistDoesNotReviveLapsedState(t *testing.T) {
	const ip = "203.0.113.7"
	s, b := newStateBlockerServer(t, firewall.FirewallState{})
	past := time.Now().Add(-time.Second)
	raw, err := encodeUndoPayload(undoPayloadIPs{
		IPs:              []string{ip},
		RestoreBlocks:    map[string]firewall.BlockedEntry{ip: {IP: ip, Reason: "old", ExpiresAt: past}},
		RestoreAllows:    map[string]firewall.AllowedEntry{ip: {IP: ip, Reason: "old", Source: firewall.SourceWhitelist, ExpiresAt: past}},
		RestoreWhitelist: map[string]time.Time{ip: past},
	})
	if err != nil {
		t.Fatal(err)
	}
	checks.GetThreatDB().AddWhitelist(ip)
	if allowErr := b.AllowIP(ip, "CSM bulk whitelist", firewall.SourceWhitelist); allowErr != nil {
		t.Fatal(allowErr)
	}
	resp, err := s.runUndoEntry(store.UndoEntry{Inverse: undoInverseThreatWhitelist, Payload: raw})
	if err != nil || resp.Count != 1 {
		t.Fatalf("undo = %+v, %v", resp, err)
	}
	if st := b.state(); len(st.Blocked) != 0 || len(st.Allowed) != 0 {
		t.Errorf("lapsed state revived: %+v", st)
	}
	if store.Global().IsWhitelisted(ip) {
		t.Error("lapsed whitelist entry revived")
	}
}

func TestUndoReportsFirewallRefusal(t *testing.T) {
	refused := errors.New("table busy")
	const ip = "203.0.113.7"

	t.Run("whitelist", func(t *testing.T) {
		s, b := newStateBlockerServer(t, firewall.FirewallState{})
		token := runBulkWhitelist(t, s, []string{ip})
		b.fail = refused
		code, _, body := runUndoStatus(t, s, token)
		if code != http.StatusInternalServerError || !strings.Contains(body, ip) || !strings.Contains(body, "table busy") {
			t.Errorf("undo = %d %s, want an error that names the address and reason", code, body)
		}
		if !store.Global().IsWhitelisted(ip) {
			t.Error("address dropped from the whitelist while its allow rule stayed")
		}
	})
	for inverse, payload := range map[string]undoPayloadIPs{
		undoInverseThreatBlock:     {IPs: []string{ip}},
		undoInverseThreatUnblock:   {IPs: []string{ip}},
		undoInverseFirewallUnblock: {IPs: []string{ip}, BlockSnapshot: true, RestoreBlocks: map[string]firewall.BlockedEntry{ip: {IP: ip, Reason: "r"}}},
	} {
		t.Run(inverse, func(t *testing.T) {
			s, b := newStateBlockerServer(t, firewall.FirewallState{})
			b.fail = refused
			token := s.recordUndoEntry(bearerRequest("POST", "/", nil), "action", inverse, "Changed 1 IP", payload)
			code, _, body := runUndoStatus(t, s, token)
			if code != http.StatusInternalServerError || !strings.Contains(body, ip) || !strings.Contains(body, "table busy") {
				t.Errorf("undo = %d %s, want an error that names the address and reason", code, body)
			}
		})
	}
	t.Run("partial", func(t *testing.T) {
		s, b := newStateBlockerServer(t, firewall.FirewallState{})
		s.blocker = refuseOneBlocker{b, ip}
		token := s.recordUndoEntry(bearerRequest("POST", "/", nil), "action", undoInverseThreatUnblock, "Unblocked 2 IPs",
			undoPayloadIPs{IPs: []string{ip, "203.0.113.8"}})
		code, resp, body := runUndoStatus(t, s, token)
		if code != http.StatusOK || resp.Count != 1 || len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], ip) {
			t.Errorf("undo = %d %s, want count 1 and a warning for %s", code, body, ip)
		}
	})
}

type refuseOneBlocker struct {
	*stateBlocker
	ip string
}

func (b refuseOneBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	if ip == b.ip {
		return errors.New("table busy")
	}
	return b.stateBlocker.BlockIP(ip, reason, ttl)
}
