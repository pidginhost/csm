//go:build linux

package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
)

func TestLiftBlockActionsAgesClaimsAndTimeoutsDuringWrite(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	clock := &leaseSteps{wall: f.at, elapsed: f.at}
	f.e.leaseClock = clock.read
	shared := BlockAction{Action: "central", IP: "2001:db8::51"}
	short := BlockAction{Action: "short", IP: "192.0.2.52"}
	long := BlockAction{Action: "long", IP: "192.0.2.53"}
	other := BlockedEntry{IP: "2001:DB8::51%fixture", ActionID: "local", ExpiresAt: f.at.Add(time.Minute)}
	writeRawFirewallState(t, f.e, FirewallState{Blocked: []BlockedEntry{
		{IP: shared.IP, ActionID: shared.Action, ExpiresAt: f.at.Add(time.Hour)},
		other,
	}})
	f.live[shared.IP] = time.Hour
	f.live[short.IP] = blockBatchMinLifetime + time.Second
	f.live[long.IP] = blockBatchMinLifetime + 2*time.Second
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	writeFirewallStateJSON = func(path string, perm os.FileMode, state any) error {
		clock.advance(time.Second)
		clock.step(time.Hour)
		return write(path, perm, state)
	}
	got, err := f.e.LiftBlockActions([]BlockAction{long, shared, short}, "")
	if err != nil || !slices.Equal(got, []bool{true, true, false}) {
		t.Fatalf("lift = %v, %v", got, err)
	}
	if f.sends != 1 || !slices.Equal(liftDeleted(t, f.sent, "blocked_ips"), []string{long.IP}) ||
		!slices.Equal(liftDeleted(t, f.sent, "blocked_ips6"), []string{shared.IP}) {
		t.Fatalf("sent %d batches deleting v4 %v, v6 %v", f.sends, liftDeleted(t, f.sent, "blocked_ips"), liftDeleted(t, f.sent, "blocked_ips6"))
	}
	if rows := readRawFirewallState(t, f.e).Blocked; !slices.Equal(rows, []BlockedEntry{other}) {
		t.Fatalf("remaining rows = %+v", rows)
	}
}

func TestLiftBlockActionsRetriesVisibleRemoval(t *testing.T) {
	action := BlockAction{Action: "central", IP: "192.0.2.54"}
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{{IP: action.IP, ActionID: action.Action}}})
	f.live[action.IP] = time.Hour
	write := writeFirewallStateJSON
	t.Cleanup(func() { writeFirewallStateJSON = write })
	cause := errors.New("unconfirmed rename")
	writes := 0
	writeFirewallStateJSON = func(path string, perm os.FileMode, state any) error {
		writes++
		if err := write(path, perm, state); err != nil {
			return err
		}
		if writes < 3 {
			return cause
		}
		return nil
	}
	for i := 1; i < 3; i++ {
		got, err := f.e.LiftBlockActions([]BlockAction{action}, "")
		if !errors.Is(err, cause) || got != nil || writes != i || f.sends != 0 {
			t.Fatalf("unconfirmed lift = %v, %v, writes %d, sends %d", got, err, writes, f.sends)
		}
	}
	got, err := f.e.LiftBlockActions([]BlockAction{action}, "")
	if err != nil || !slices.Equal(got, []bool{true}) || writes != 3 || f.sends != 1 {
		t.Fatalf("retried lift = %v, %v, writes %d, sends %d", got, err, writes, f.sends)
	}
	if audit := liftAudit(t, f.e); !slices.Equal(audit, [][3]string{{"lift", SourceAutoResponse, ""}}) {
		t.Fatalf("file audit after retry = %v", audit)
	}
}

func TestLiftBlockActionsAuditsReason(t *testing.T) {
	action := BlockAction{Action: "replaced", IP: "192.0.2.56"}
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{{IP: action.IP, ActionID: action.Action}}})
	f.live[action.IP] = time.Hour
	const reason = "replaced by a range block"
	if got, err := f.e.LiftBlockActions([]BlockAction{action}, reason); err != nil || !slices.Equal(got, []bool{true}) {
		t.Fatalf("lift = %v, %v", got, err)
	}
	if audit := liftAudit(t, f.e); !slices.Equal(audit, [][3]string{{"lift", SourceAutoResponse, reason}}) {
		t.Fatalf("file audit = %v, want the reason", audit)
	}
}

func TestLiftBlockActionsRetriesWholeBatchAfterExpiry(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	expired := BlockAction{Action: "expired", IP: "192.0.2.55"}
	live := BlockAction{Action: "live", IP: "2001:db8::55"}
	f.live[expired.IP], f.live[live.IP] = time.Hour, time.Hour
	f.reply = func(req []netlink.Message) ([]netlink.Message, error) {
		delete(f.live, expired.IP)
		return nltest.Error(int(syscall.ENOENT), req)
	}
	actions := []BlockAction{expired, live}
	if got, err := f.e.LiftBlockActions(actions, ""); !errors.Is(err, syscall.ENOENT) || got != nil || f.sends != 1 {
		t.Fatalf("rejected batch = %v, %v, sends %d", got, err, f.sends)
	}
	f.reply, f.sent = nil, nil
	if got, err := f.e.LiftBlockActions(actions, ""); err != nil || !slices.Equal(got, []bool{true, true}) || f.sends != 2 {
		t.Fatalf("retried batch = %v, %v, sends %d", got, err, f.sends)
	}
	if len(liftDeleted(t, f.sent, "blocked_ips")) != 0 || !slices.Equal(liftDeleted(t, f.sent, "blocked_ips6"), []string{live.IP}) {
		t.Fatal("retry must delete only the surviving element")
	}
}

func TestLiftBlockActionsRequiresReadableOwnershipOnRetry(t *testing.T) {
	for _, preserved := range []bool{false, true} {
		f := newBatchFixture(t, FirewallState{})
		action := BlockAction{Action: "central", IP: "192.0.2.56"}
		f.live[action.IP] = time.Hour
		path := filepath.Join(f.e.statePath, "state.json")
		if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		if preserved {
			f.e.loadStateFile()
			if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
				t.Fatalf("loading changed the unreadable rows: %q, %v", data, err)
			}
			if held, err := f.e.HeldBlockActions([]BlockAction{action}); !errors.Is(err, ErrBlockBatchState) || held != nil {
				t.Fatalf("held check with preserved ownership = %v, %v", held, err)
			}
		}
		for range 2 {
			got, err := f.e.LiftBlockActions([]BlockAction{action}, "")
			if !errors.Is(err, ErrBlockBatchState) || got != nil || f.sends != 0 {
				t.Fatalf("preserved %t: unreadable ownership returned %v, %v, sends %d", preserved, got, err, f.sends)
			}
		}
		other := BlockedEntry{IP: action.IP, ActionID: "local"}
		writeRawFirewallState(t, f.e, FirewallState{Blocked: []BlockedEntry{other}})
		got, err := f.e.LiftBlockActions([]BlockAction{action}, "")
		if err != nil || !slices.Equal(got, []bool{true}) || f.sends != 0 {
			t.Fatalf("preserved %t: restored ownership returned %v, %v, sends %d", preserved, got, err, f.sends)
		}
	}
}

func TestLiftBlockActionsPreservesRawClaims(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	central := BlockAction{Action: "central", IP: "2001:DB8::57%fixture"}
	local := BlockedEntry{IP: "2001:0db8::57", ActionID: "local", ExpiresAt: f.at.Add(time.Hour)}
	legacy := BlockedEntry{IP: "192.0.2.58", Automatic: true, ExpiresAt: f.at.Add(time.Hour)}
	writeRawFirewallState(t, f.e, FirewallState{Blocked: []BlockedEntry{
		local,
		{IP: "2001:db8::57", ActionID: central.Action},
		{IP: "2001:db8::57%fixture", ActionID: central.Action},
		legacy,
	}})
	f.e.loadStateFile()
	f.e.unverifiedBlockActions = map[string]bool{local.ActionID: true}
	f.live["2001:db8::57"], f.live[legacy.IP] = time.Hour, time.Hour
	got, err := f.e.LiftBlockActions([]BlockAction{central, {Action: retireID(legacy), IP: legacy.IP}}, "")
	if err != nil || !slices.Equal(got, []bool{true, true}) || f.sends != 0 {
		t.Fatalf("shared and imported addresses returned %v, %v, sends %d", got, err, f.sends)
	}
	local.Unverified = true
	if got := readRawFirewallState(t, f.e).Blocked; !slices.Equal(got, []BlockedEntry{local, legacy}) {
		t.Fatalf("remaining ownership = %+v", got)
	}
}

func TestLiftBlockActionsWaitsForUnreadableFamily(t *testing.T) {
	six := BlockAction{Action: "central6", IP: "2001:db8::59"}
	four := BlockAction{Action: "central4", IP: "192.0.2.59"}
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: six.IP, ActionID: six.Action}, {IP: four.IP, ActionID: four.Action},
	}})
	f.e.cfg.IPv6 = false
	f.live[six.IP], f.live[four.IP] = time.Hour, time.Hour
	writes := f.countWrites(t)
	got, err := f.e.LiftBlockActions([]BlockAction{six, four}, "")
	if err != nil || !slices.Equal(got, []bool{false, true}) || *writes != 1 || f.sends != 1 {
		t.Fatalf("mixed lift = %v, %v, writes %d, sends %d", got, err, *writes, f.sends)
	}
	if len(readRawFirewallState(t, f.e).Blocked) != 0 || len(liftDeleted(t, f.sent, "blocked_ips6")) != 0 ||
		!slices.Equal(liftDeleted(t, f.sent, "blocked_ips"), []string{four.IP}) {
		t.Fatal("expected both rows removed and only the readable element deleted")
	}
	f.e.cfg.IPv6 = true
	f.sent = nil
	got, err = f.e.LiftBlockActions([]BlockAction{six}, "")
	if err != nil || !slices.Equal(got, []bool{true}) || *writes != 1 || f.sends != 2 ||
		!slices.Equal(liftDeleted(t, f.sent, "blocked_ips6"), []string{six.IP}) {
		t.Fatalf("IPv6 retry = %v, %v, writes %d, sends %d", got, err, *writes, f.sends)
	}
}

func TestReplacementLiftAfterOperatorRemoval(t *testing.T) {
	const ip = "192.0.2.56"
	for _, reblocked := range []bool{false, true} {
		var state FirewallState
		if reblocked {
			state.Blocked = []BlockedEntry{{IP: ip, Reason: "operator"}}
		}
		f := newBatchFixture(t, state)
		if reblocked {
			f.live[ip] = 0
		}
		got, err := f.e.LiftBlockActions([]BlockAction{{IP: ip, Action: "replaced"}}, "replaced by a range block")
		if err != nil || !slices.Equal(got, []bool{true}) || f.sends != 0 || len(liftRows(t, f)) != len(state.Blocked) {
			t.Fatalf("reblocked %t: got %v, %v, sends %d, rows %v", reblocked, got, err, f.sends, liftRows(t, f))
		}
		if audit := liftAudit(t, f.e); len(audit) != 0 {
			t.Fatalf("audited an absent row: %+v", audit)
		}
	}
}

func TestStartupAuditsOnlyRemovedReplacements(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "firewall")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &Engine{statePath: dir, cfg: &FirewallConfig{}}
	writeEngineStateFile(t, dir, FirewallState{Blocked: []BlockedEntry{
		{IP: "192.0.2.1", ActionID: "member", Unverified: true},
		{IP: "192.0.2.2", ActionID: "failed", Unverified: true},
	}})
	for _, want := range []int{2, 0} {
		n, err := e.RemoveBlockActionRows([]string{"member", "absent", "failed"}, "member", "absent")
		if err != nil || n != want {
			t.Fatalf("removed %d, %v, want %d", n, err, want)
		}
	}
	audit := ReadAuditLog(root, 10)
	if len(audit) != 1 || audit[0].IP != "192.0.2.1" || audit[0].Action != "lift" || audit[0].Reason != "replaced by a range block" {
		t.Fatalf("startup audit = %+v", audit)
	}
}
