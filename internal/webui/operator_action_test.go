package webui

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/blockop/blockoptest"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

func TestOperatorLifetimeConflictStatusByRoute(t *testing.T) {
	s := newTestServerWithFirewall(t, "")
	for _, cause := range []error{firewall.ErrPermanentBlock, firewall.ErrLongerBlock} {
		fw := &blockoptest.Firewall{Err: fmt.Errorf("refused: %w", cause)}
		s.blocker = fw
		for _, tc := range []struct {
			handler http.HandlerFunc
			prefix  string
			status  int
		}{
			{s.apiBlockIP, "Block failed", http.StatusInternalServerError},
			{s.apiUnblockIP, "Unblock failed", http.StatusInternalServerError},
			{s.apiThreatBlockIP, "block failed", http.StatusConflict},
			{s.apiThreatBlockIPPermanent, "block failed", http.StatusConflict},
		} {
			w := postJSON(tc.handler, `{"ip":"192.0.2.10"}`)
			assertJSONErrorResponse(t, w, tc.status, tc.prefix+": "+fw.Err.Error())
		}
	}
}

func TestThreatBlockReportsLiveWarnings(t *testing.T) {
	for _, permanent := range []bool{false, true} {
		t.Run(fmt.Sprintf("permanent=%t", permanent), func(t *testing.T) {
			s, _ := threatTestServer(t)
			fw := &blockoptest.Firewall{Cloudflare: true, Err: fmt.Errorf("delivery: %w", firewall.ErrActionAuditPending)}
			s.blocker = fw
			handler := s.apiThreatBlockIP
			if permanent {
				handler = s.apiThreatBlockIPPermanent
			}
			const ip = "192.0.2.10"
			w := postJSON(handler, `{"ip":"::ffff:192.0.2.10"}`)
			got := decodeBody(t, w)
			if w.Code != http.StatusOK || got["ok"] != true || got["ip"] != ip || got["permanent"] != permanent {
				t.Fatalf("block status = %d, reply = %v", w.Code, got)
			}
			if want := blockop.AuditPendingWarning + "; " + firewall.CloudflareCoverageWarning; got["warning"] != want {
				t.Errorf("warning = %v, want %q", got["warning"], want)
			}
			lifetime := "for 24h"
			if permanent {
				lifetime = "permanently"
			}
			want := []any{"blocked in firewall " + lifetime, "added to threat DB " + lifetime}
			if actions, ok := got["actions"].([]any); !ok || !slices.Equal(actions, want) {
				t.Errorf("actions = %v, want the firewall and threat records", got["actions"])
			}
			entry, found := store.Global().GetPermanentBlock(ip)
			if !found || entry.ExpiresAt.IsZero() != permanent || entry.Source != store.ThreatSourceOperator || len(fw.Changes) != 1 {
				t.Fatalf("threat row = %+v, found = %t, firewall changes = %+v", entry, found, fw.Changes)
			}
		})
	}
}

type pendingUnbanBlocker struct {
	*fullBlocker
	row              firewall.SubnetEntry
	ipErr, subnetErr error
}

func (b *pendingUnbanBlocker) UnblockIP(ip string) error {
	return errors.Join(b.fullBlocker.UnblockIP(ip), b.ipErr)
}

func (b *pendingUnbanBlocker) UnbanIP(ip string) error {
	return errors.Join(b.fullBlocker.UnbanIP(ip), b.ipErr)
}

func (b *pendingUnbanBlocker) BlockedSubnets() []firewall.SubnetEntry {
	return []firewall.SubnetEntry{b.row}
}

func (b *pendingUnbanBlocker) UnblockSubnetIfUnchanged(row firewall.SubnetEntry) error {
	return errors.Join(b.fullBlocker.UnblockSubnetIfUnchanged(row), b.subnetErr)
}

func TestUnbanReportsAppliedIPBeforeSubnetFailure(t *testing.T) {
	const ip, cidr = "203.0.113.5", "203.0.113.0/24"
	for _, unsupported := range []bool{false, true} {
		t.Run(fmt.Sprintf("unsupported=%t", unsupported), func(t *testing.T) {
			s := newTestServer(t, "")
			fw := &pendingUnbanBlocker{
				fullBlocker: newFullBlocker(),
				row:         firewall.SubnetEntry{CIDR: cidr, Reason: "auto-netblock", Source: firewall.SourceAutoResponse, Automatic: true},
				ipErr:       firewall.ErrActionAuditPending,
			}
			fw.blocked[ip], fw.subnetsBlocked[cidr] = "auto", "operator replacement"
			s.blocker = fw
			status, failure := http.StatusInternalServerError, "Subnet "+cidr+" changed during unban"
			if unsupported {
				s.blocker = struct {
					IPBlocker
					selfUnbanner
					subnetReader
				}{fw, fw, fw}
				status, failure = http.StatusNotImplemented, "Safe subnet removal is not supported: "+cidr
			}
			w := postJSON(s.apiFirewallUnban, `{"ip":"203.0.113.5"}`)
			assertJSONErrorResponse(t, w, status, "IP unblocked. A release audit record is pending. "+failure)
			if len(fw.blocked) != 0 || fw.subnetsBlocked[cidr] != "operator replacement" || !slices.Equal(fw.unbanned, []string{ip}) {
				t.Errorf("wrong release: %+v", fw.fullBlocker)
			}
		})
	}
}

func TestUnbanPendingAuditKeepsAppliedChanges(t *testing.T) {
	pending := fmt.Errorf("delivery: %w", firewall.ErrActionAuditPending)
	for _, tc := range []struct {
		scope            string
		ipErr, subnetErr error
	}{
		{"admin", pending, nil},
		{"unban", nil, pending},
		{"unban", pending, pending},
	} {
		t.Run(fmt.Sprintf("%s/ip=%t/subnet=%t", tc.scope, tc.ipErr != nil, tc.subnetErr != nil), func(t *testing.T) {
			const ip = "203.0.113.5"
			s := newTestServerWithBbolt(t, "")
			t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
			checks.GetThreatDB().AddTemporary(ip, "auto", time.Hour)
			row := firewall.SubnetEntry{CIDR: "203.0.113.0/24", Reason: "auto-netblock", Source: firewall.SourceAutoResponse, Automatic: true}
			fw := &pendingUnbanBlocker{newFullBlocker(), row, tc.ipErr, tc.subnetErr}
			fw.blocked[ip], fw.subnetsBlocked[row.CIDR] = "auto", row.Reason
			s.blocker = fw
			w := postScopedUnban(t, s, ip, tc.scope)
			got := decodeBody(t, w)
			if got["ok"] != true || got["success"] != true || got["warning"] != blockop.AuditPendingWarning ||
				got["subnet_removed"] != row.CIDR || got["subnet_kept"] != nil {
				t.Errorf("unban reply = %v", got)
			}
			releases, other := fw.unblocked, fw.unbanned
			if tc.scope == "unban" {
				releases, other = other, releases
			}
			if !slices.Equal(releases, []string{ip}) || len(other) != 0 || len(fw.blocked)+len(fw.subnetsBlocked) != 0 {
				t.Errorf("wrong release: %+v", fw.fullBlocker)
			}
			if _, found := store.Global().GetPermanentBlock(ip); found {
				t.Error("unban retained temporary evidence")
			}
		})
	}
}
