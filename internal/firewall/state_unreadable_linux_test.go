//go:build linux

package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

var unreadableStateAt = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// runningTableEngine runs against a kernel that already has the CSM table;
// sent records every message an Apply sends to it.
func runningTableEngine(t *testing.T, dir string) (*Engine, *[]netlink.Message) {
	t.Helper()
	conn, sent := nftConnCapturingRules(t)
	return &Engine{
		statePath:   dir,
		cfg:         &FirewallConfig{},
		conn:        conn,
		expiryClock: func() time.Time { return unreadableStateAt },
		listTables: func() ([]*nftables.Table, error) {
			return []*nftables.Table{{Name: "csm", Family: nftables.TableFamilyINet}}, nil
		},
		readRuleset: func() (string, error) { return "table inet csm {}", nil },
	}, sent
}

// Rows the engine cannot read are not "no rows": a write would replace every
// block and allow they hold. It refuses and leaves them alone; opening the
// store decides what becomes of them.
func TestUnreadableStateIsNeverWrittenOver(t *testing.T) {
	dir := t.TempDir()
	e, _ := runningTableEngine(t, dir)
	path := filepath.Join(dir, "state.json")
	bad := []byte(`{"blocked": [{"ip": "203.0.113.9"`)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got := e.loadStateFile(); len(got.Blocked) != 0 || len(got.Allowed) != 0 {
			t.Fatalf("unreadable state loaded as %+v", got)
		}
		if err := e.saveBlockedEntry(BlockedEntry{IP: "198.51.100.4", Reason: "operator"}); !errors.Is(err, ErrStateCorrupt) {
			t.Fatalf("save = %v, want a refusal", err)
		}
		if err := e.saveState(&FirewallState{}); !errors.Is(err, ErrStateCorrupt) {
			t.Fatalf("save of no rows = %v, want a refusal", err)
		}
		if _, ok := e.loadStateFileRawLocked(); ok {
			t.Fatal("a raw read accepted unreadable state")
		}
	}
	if e.IsBlocked("198.51.100.4") {
		t.Fatal("a refused block is reported as active")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("files = %v, %v; want only the unreadable one", entries, err)
	}
	if kept, err := os.ReadFile(path); err != nil || string(kept) != string(bad) {
		t.Fatalf("file = %q, %v; want the unreadable bytes", kept, err)
	}
}

// An engine that already holds its state keeps it across an unreadable
// rewrite; nothing is moved or changed.
func TestUnreadableRewriteKeepsHeldState(t *testing.T) {
	dir := t.TempDir()
	e, _ := runningTableEngine(t, dir)
	if err := e.saveBlockedEntry(BlockedEntry{IP: "198.51.100.5", Reason: "operator"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !e.IsBlocked("198.51.100.5") {
		t.Fatal("held state dropped on an unreadable rewrite")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "{not json" {
		t.Fatalf("file = %q, %v; want it untouched", got, err)
	}
}

// Apply refuses rows it cannot read before the kernel, which keeps running
// the ruleset it has, with its blocks. Once they can be read it goes on.
func TestApplyRefusesUnreadableState(t *testing.T) {
	dir := t.TempDir()
	e, sent := runningTableEngine(t, dir)
	e.appliedRuleset = "running baseline"
	readRuleset := e.readRuleset
	e.readRuleset = func() (string, error) {
		t.Fatal("a refused replacement must not capture a new baseline")
		return "", nil
	}
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.Apply(); !errors.Is(err, ErrStateCorrupt) || len(*sent) != 0 || e.appliedRuleset != "running baseline" {
			t.Fatalf("Apply = %v (%d messages sent), baseline %q; want a refusal that keeps the running rules", err, len(*sent), e.appliedRuleset)
		}
		if data, readErr := os.ReadFile(path); readErr != nil || string(data) != "{not json" {
			t.Fatalf("state file = %q, %v; want it untouched", data, readErr)
		}
	}
	e.readRuleset = readRuleset
	writeEngineStateFile(t, dir, FirewallState{Blocked: []BlockedEntry{{IP: "192.0.2.31"}}})
	if err := e.Apply(); err != nil {
		t.Fatalf("Apply on readable rows = %v", err)
	}
	if got := len(newSetElemTimeouts(t, *sent, "blocked_ips")); got != 1 {
		t.Fatalf("%d blocks seeded, want the saved one", got)
	}
}

// A state path the engine cannot even stat is refused the same way: the
// empty state it used to install let Apply clear the kernel's blocks.
func TestApplyRefusesStateItCannotStat(t *testing.T) {
	file := filepath.Join(t.TempDir(), "firewall")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e, sent := runningTableEngine(t, file)
	if err := e.Apply(); !errors.Is(err, syscall.ENOTDIR) || len(*sent) != 0 {
		t.Fatalf("Apply = %v (%d messages sent), want a refusal that keeps the running rules", err, len(*sent))
	}
}

func TestApplyRefusesStatFailure(t *testing.T) {
	dir := t.TempDir()
	e, sent := runningTableEngine(t, dir)
	path := filepath.Join(dir, "state.json")
	if err := os.Symlink("state.json", path); err != nil {
		t.Fatal(err)
	}
	err := e.Apply()
	if !errors.Is(err, syscall.ELOOP) || len(*sent) != 0 {
		t.Fatalf("Apply = %v, sent=%d; want refusal", err, len(*sent))
	}
	if target, err := os.Readlink(path); err != nil || target != "state.json" {
		t.Fatalf("state link changed: %q, %v", target, err)
	}
}

func TestRefusedStateWriteRetainsHeldState(t *testing.T) {
	dir := t.TempDir()
	e, _ := runningTableEngine(t, dir)
	if err := e.saveBlockedEntry(BlockedEntry{IP: "198.51.100.5", Reason: "operator"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	broken := []byte("{broken")
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.saveBlockedEntry(BlockedEntry{IP: "198.51.100.6", Reason: "operator"}); !errors.Is(err, ErrStateCorrupt) {
		t.Fatalf("save = %v, want a refusal", err)
	}
	if !e.IsBlocked("198.51.100.5") || e.IsBlocked("198.51.100.6") {
		t.Error("refused write lost the held block or published the refused block")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(broken) {
		t.Fatalf("refused write changed unreadable bytes: %q, %v", got, err)
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.saveBlockedEntry(BlockedEntry{IP: "198.51.100.6", Reason: "operator"}); err != nil {
		t.Fatal(err)
	}
	state, ok := e.loadStateFileRawLocked()
	if !ok || len(state.Blocked) != 2 || !e.IsBlocked("198.51.100.5") || !e.IsBlocked("198.51.100.6") {
		t.Fatalf("retry did not save both blocks: %+v, readable=%v", state, ok)
	}
}

// After a reboot the kernel has no CSM table. Rows that cannot be read must
// not leave the host without its base rules: Apply installs them with no
// saved entries, still refuses startup, and leaves the saved rows alone.
func TestApplyInstallsBaseRulesWhenStateIsUnreadable(t *testing.T) {
	for cause, want := range map[string]error{"content": ErrStateCorrupt, "stat": syscall.ELOOP} {
		dir := t.TempDir()
		e, sent := runningTableEngine(t, dir)
		e.listTables = func() ([]*nftables.Table, error) { return nil, nil }
		path := filepath.Join(dir, "state.json")
		if cause == "content" {
			if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Symlink("state.json", path); err != nil {
			t.Fatal(err)
		}
		if err := e.Apply(); !errors.Is(err, want) || len(*sent) == 0 {
			t.Fatalf("%s: Apply = %v, sent=%d; want the base rules installed and startup refused", cause, err, len(*sent))
		}
		if capturedTypes(*sent, unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWTABLE) != 1 ||
			capturedTypes(*sent, unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWCHAIN) != 2 {
			t.Fatalf("%s: base table and input/output chains were not installed", cause)
		}
		if got := len(newSetElemTimeouts(t, *sent, "blocked_ips")); got != 0 {
			t.Fatalf("%s: %d blocks seeded from unreadable state", cause, got)
		}
		if cause == "content" {
			if got, err := os.ReadFile(path); err != nil || string(got) != "{broken" {
				t.Fatalf("state bytes = %q, %v; want them untouched", got, err)
			}
		}
		if err := e.saveState(&FirewallState{}); !errors.Is(err, want) {
			t.Fatalf("%s: save after the base install = %v; want refusal", cause, err)
		}
	}
}

// A listing that fails cannot tell a running ruleset from an empty kernel:
// nothing is sent and both causes are reported.
func TestApplyRefusesUnreadableStateWhenListingFails(t *testing.T) {
	dir := t.TempDir()
	e, sent := runningTableEngine(t, dir)
	e.listTables = func() ([]*nftables.Table, error) { return nil, errors.New("netlink: ENOBUFS") }
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := e.Apply()
	if !errors.Is(err, ErrStateCorrupt) || !errors.Is(err, errTableListing) || len(*sent) != 0 {
		t.Fatalf("Apply = %v, sent=%d; want both causes and no change", err, len(*sent))
	}
}

// A failed base install must still name the unreadable rows.
func TestApplyKeepsReadErrorWhenBaseInstallFails(t *testing.T) {
	e, _ := runningTableEngine(t, t.TempDir())
	e.listTables = func() ([]*nftables.Table, error) { return nil, nil }
	e.conn = nftConnReturningErr(t, syscall.EPERM)
	path := filepath.Join(e.statePath, "state.json")
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.readRuleset = func() (string, error) {
		t.Fatal("failed install must not capture a ruleset baseline")
		return "", nil
	}
	err := e.Apply()
	if !errors.Is(err, ErrStateCorrupt) || !errors.Is(err, syscall.EPERM) {
		t.Fatalf("Apply = %v; want read and kernel errors", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "{broken" {
		t.Fatalf("state bytes = %q, %v", got, err)
	}
}

// Rows that become readable while an Apply without them runs must not be
// picked up halfway: the port allows would go in without the blocks.
func TestApplyBaseRulesIgnoreStateReadableHalfway(t *testing.T) {
	for _, loaded := range []bool{false, true} {
		t.Run(fmt.Sprint("read before ", loaded), func(t *testing.T) {
			e, sent := runningTableEngine(t, t.TempDir())
			e.cfg.IPv6 = true
			path := filepath.Join(e.statePath, "state.json")
			if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
				t.Fatal(err)
			}
			if loaded {
				_ = e.loadStateFile()
			}
			state := FirewallState{
				Blocked:    []BlockedEntry{{IP: "192.0.2.31"}, {IP: "2001:db8::31"}},
				Allowed:    []AllowedEntry{{IP: "198.51.100.32"}, {IP: "2001:db8::32"}},
				BlockedNet: []SubnetEntry{{CIDR: "203.0.113.0/24"}, {CIDR: "2001:db8:33::/64"}},
				PortAllowed: []PortAllowEntry{
					{IP: "192.0.2.34", Port: 3306, Proto: "tcp"},
					{IP: "2001:db8::34", Port: 3306, Proto: "tcp"},
				},
			}
			data, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			rewrite := func() {
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			e.listTables = func() ([]*nftables.Table, error) {
				rewrite()
				return nil, nil
			}
			if err := e.Apply(); !errors.Is(err, ErrStateCorrupt) {
				t.Fatalf("Apply = %v; want the read error", err)
			}
			if capturedTypes(*sent, unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWTABLE) != 1 ||
				capturedTypes(*sent, unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWCHAIN) != 2 {
				t.Fatal("base table and input/output chains were not installed")
			}
			for _, set := range []string{"blocked_ips", "blocked_ips6", "allowed_ips", "allowed_ips6", "blocked_nets", "blocked_nets6"} {
				if got := len(newSetElemTimeouts(t, *sent, set)); got != 0 {
					t.Errorf("%s seeded %d entries after the rows were unreadable", set, got)
				}
			}
			for _, row := range state.PortAllowed {
				key := net.ParseIP(row.IP).To4()
				if key == nil {
					key = net.ParseIP(row.IP).To16()
				}
				for _, msg := range *sent {
					if uint16(msg.Header.Type) == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE && bytes.Contains(msg.Data, key) {
						t.Errorf("port allow for %s installed after the rows were unreadable", row.IP)
					}
				}
			}
			if e.appliedRuleset != "table inet csm {}" {
				t.Fatalf("installed base ruleset has no baseline: %q", e.appliedRuleset)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("replacement state changed: %q, %v", got, err)
			}
		})
	}
}

func capturedTypes(messages []netlink.Message, want uint16) int {
	count := 0
	for _, msg := range messages {
		if uint16(msg.Header.Type) == want {
			count++
		}
	}
	return count
}
