//go:build linux

package firewall

import (
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
)

// A module the kernel loads while the rules are being sent is recorded, also
// when the load then fails.
func TestRulesetLoadRecordsOwnModules(t *testing.T) {
	state, dir := moduleFixture(t)
	writeModules(t, "ext4")
	e := &Engine{
		cfg:       &FirewallConfig{},
		statePath: dir,
		listTables: func() ([]*nftables.Table, error) {
			writeModules(t, "ext4", "nf_tables", "rootkit", "nft_ct")
			return nil, errors.New("netlink: ENOBUFS")
		},
	}
	if err := e.Apply(); err == nil {
		t.Fatal("Apply succeeded with a failed table listing")
	}
	own := OwnModules(state)
	if !own["nf_tables"] || len(own) != 1 {
		t.Fatalf("got %v, want only nf_tables", own)
	}
}

func TestModuleAttributionDuringPlanningAndRestore(t *testing.T) {
	state, dir := moduleFixture(t)
	writeModules(t, "ext4")
	stop := errors.New("stop at generation query")
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		if len(req) == 0 {
			return nil, io.EOF
		}
		writeModules(t, "ext4", "nf_tables", "nft_ct", "nft_log")
		return nil, stop
	}))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{conn: conn, cfg: &FirewallConfig{}, statePath: dir}
	if err := e.AttachLifecycle(&Lifecycle{Store: replayLifecycleStore{}}); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(); !errors.Is(err, stop) {
		t.Fatalf("planning error = %v", err)
	}
	if got := ownModuleNames(state); !slices.Equal(got, []string{"nf_tables"}) {
		t.Errorf("generation query attributed %v", got)
	}
	source, captured := gateTestEngine(t, gateTestConfig(false, true))
	e.conn = chainListing(t, applyCaptured(t, source, captured), nil)
	e.readRuleset = func() (string, error) { return "restored rules", nil }
	restoreErr, monitorErr := e.RestoreRuleset("restored rules", func() error {
		writeModules(t, "ext4", "nf_tables", "nft_ct", "nft_log", "nf_conntrack", "nft_compat")
		return nil
	})
	if restoreErr != nil || monitorErr != nil {
		t.Fatalf("restore=%v monitor=%v", restoreErr, monitorErr)
	}
	if got := ownModuleNames(state); !slices.Equal(got, []string{"nf_conntrack", "nf_tables"}) {
		t.Errorf("after rollback got %v", got)
	}
}

func TestUnverifiedRollbackDoesNotAttributeModules(t *testing.T) {
	state, dir := moduleFixture(t)
	writeModules(t, "ext4")
	source, captured := gateTestEngine(t, gateTestConfig(false, true))
	e := &Engine{
		statePath:   dir,
		conn:        chainListing(t, applyCaptured(t, source, captured), nil),
		readRuleset: func() (string, error) { return "other rules", nil },
	}
	restoreErr, monitorErr := e.RestoreRuleset("saved rules", func() error {
		writeModules(t, "ext4", "nft_ct")
		return nil
	})
	if restoreErr != nil || monitorErr == nil {
		t.Fatalf("restore=%v monitor=%v", restoreErr, monitorErr)
	}
	if got := ownModuleNames(state); len(got) != 0 {
		t.Fatalf("unverified restore attributed %v", got)
	}
}

func TestRulesetFlushAttributesOnlyEnabledExpressions(t *testing.T) {
	for _, logging := range []bool{false, true} {
		state, dir := moduleFixture(t)
		writeModules(t, "ext4", "nf_tables")
		conn, _ := nftConnCapturingRules(t)
		ack := conn.TestDial
		conn.TestDial = func(req []netlink.Message) ([]netlink.Message, error) {
			writeModules(t, "ext4", "nf_tables", "nft_ct", "nft_limit", "nft_log", "nft_connlimit", "nft_reject", "nft_queue")
			return ack(req)
		}
		e := &Engine{
			conn: conn, cfg: &FirewallConfig{LogDropped: logging}, statePath: dir,
			listTables: func() ([]*nftables.Table, error) { return nil, nil },
			readRuleset: func() (string, error) {
				writeModules(t, "ext4", "nf_tables", "nft_ct", "nft_limit", "nft_log", "nf_conntrack")
				return "verified", nil
			},
		}
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		want := []string{"nft_ct"}
		if logging {
			want = append(want, "nft_limit", "nft_log")
		}
		if got := ownModuleNames(state); !slices.Equal(got, want) {
			t.Errorf("logging=%t: got %v, want %v", logging, got, want)
		}
	}
}
