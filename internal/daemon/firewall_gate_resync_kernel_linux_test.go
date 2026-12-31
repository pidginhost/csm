//go:build linux && nftkernel

package daemon

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"

	"github.com/pidginhost/csm/internal/firewall"
)

// The re-read startup installs reaches the engine it started: with the gate
// gone from the kernel the batch proof stops demanding it.
func TestKernelStartupGateResyncReachesTheStartedEngine(t *testing.T) {
	isolatedNetns(t)
	unproven := false
	d, _, _ := gatedFirewall(t, &unproven)
	d.cfg.Firewall.BlockForwarded = true
	d.startFirewallUsing(firewallStartupOps{
		newEngine: firewall.NewEngine,
		apply:     (*firewall.Engine).Apply,
		unproven:  func([]string) ([]string, error) { return nil, nil },
		settled:   func([]string) ([]string, error) { return nil, nil },
	})
	if d.fwEngine == nil {
		t.Fatal("the firewall did not start")
	}
	if err := d.fwEngine.ProbeBlockState(); err != nil {
		t.Fatalf("probe with the gate built = %v", err)
	}
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}
	// preblock jumps to blockgate, so it goes first.
	for _, name := range []string{"preblock", "blockgate"} {
		conn.DelChain(&nftables.Chain{Name: name, Table: table})
		if err = conn.Flush(); err != nil {
			t.Fatalf("deleting %s: %v", name, err)
		}
	}
	if err = d.fwEngine.ProbeBlockState(); !errors.Is(err, firewall.ErrBlockRules) {
		t.Fatalf("probe with the gate removed behind the engine = %v, want ErrBlockRules", err)
	}
	firewallDeadmanMu.Lock()
	resync := firewallRollbackMonitor
	firewallDeadmanMu.Unlock()
	if resync == nil {
		t.Fatal("startup left no gate re-read for a rollback")
	}
	if err, _ = resync.RestoreRuleset("", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err = d.fwEngine.ProbeBlockState(); err != nil {
		t.Fatalf("probe after the re-read = %v; want the gate no longer required", err)
	}
}

// Exercise the CLI snapshot and the real nft text round trip. A table edit
// present in the dump must still differ from the engine's installation proof.
func TestKernelConfirmationWindowRestoresIntegrityBaseline(t *testing.T) {
	for _, edited := range []bool{false, true} {
		t.Run(map[bool]string{true: "outside edit", false: "clean"}[edited], func(t *testing.T) {
			isolatedNetns(t)
			path := os.Getenv("PATH")
			unproven := false
			d, _, _ := gatedFirewall(t, &unproven)
			t.Setenv("PATH", path)
			d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, apply: (*firewall.Engine).Apply})
			if d.fwEngine == nil {
				t.Fatal("engine did not start")
			}
			before, err := d.fwEngine.RulesetSnapshot()
			if err != nil || before.Applied == "" || before.Applied != before.Current {
				t.Fatalf("missing initial proof: %v", err)
			}
			if edited {
				conn, connErr := nftables.New()
				if connErr != nil {
					t.Fatal(connErr)
				}
				conn.AddChain(&nftables.Chain{Name: "extra", Table: &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}})
				if err = conn.Flush(); err != nil {
					t.Fatal(err)
				}
			}
			dumped, err := d.fwEngine.RulesetSnapshot()
			if err != nil || dumped.Applied != before.Applied || (dumped.Current != before.Applied) != edited {
				t.Fatalf("unexpected table before the window: err=%v outside edit=%v", err, edited)
			}
			d.cfg.ConfigFile = filepath.Join(t.TempDir(), "csm.yaml")
			writeTestFile(t, d.cfg.ConfigFile, "firewall:\n  enabled: true\n  tcp_in: [8443]\n")
			c := &ControlListener{d: d}
			if _, err = c.handleFirewallApplyConfirmed(nil); err != nil {
				t.Fatal(err)
			}
			if candidate := d.fwEngine.AppliedRuleset(); candidate == "" || candidate == before.Applied {
				t.Fatal("candidate did not install a different baseline")
			}
			confirm, rollback, _ := firewallRollbackFiles(d.cfg.StatePath)
			marker := mustRead(t, confirm)
			firewallDeadmanMu.Lock()
			err = restoreFirewallRollback(confirm, rollback, marker)
			firewallDeadmanMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			after, err := d.fwEngine.RulesetSnapshot()
			if err != nil || after.Applied != before.Applied || after.Current != dumped.Current {
				t.Fatalf("restore err=%v saved baseline retained=%v dump restored=%v outside edit=%v", err, after.Applied == before.Applied, after.Current == dumped.Current, edited)
			}
		})
	}
}

// Container runtimes keep their port mappings in their own tables. A
// rollback must leave those alone, including what changed inside the window.
func TestKernelRollbackLeavesOtherTablesAlone(t *testing.T) {
	isolatedNetns(t)
	path := os.Getenv("PATH")
	unproven := false
	d, _, _ := gatedFirewall(t, &unproven)
	t.Setenv("PATH", path)
	d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, apply: (*firewall.Engine).Apply})
	if d.fwEngine == nil {
		t.Fatal("engine did not start")
	}
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := conn.AddTable(&nftables.Table{Name: "nat", Family: nftables.TableFamilyIPv4})
	chain := conn.AddChain(&nftables.Chain{Name: "DOCKER", Table: table})
	publish := func(name string) {
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, UserData: []byte(name), Exprs: []expr.Any{&expr.Counter{}}})
		if err = conn.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	// A handle changes when a rule is recreated, so equal handles mean the
	// table was never touched.
	published := func() map[string]uint64 {
		rules, listErr := conn.GetRules(table, chain)
		if listErr != nil {
			t.Fatal(listErr)
		}
		handles := make(map[string]uint64, len(rules))
		for _, rule := range rules {
			handles[string(rule.UserData)] = rule.Handle
		}
		return handles
	}
	publish("before the window")
	before := d.fwEngine.AppliedRuleset()

	d.cfg.ConfigFile = filepath.Join(t.TempDir(), "csm.yaml")
	writeTestFile(t, d.cfg.ConfigFile, "firewall:\n  enabled: true\n  tcp_in: [8443]\n")
	c := &ControlListener{d: d}
	if _, err = c.handleFirewallApplyConfirmed(nil); err != nil {
		t.Fatal(err)
	}
	publish("inside the window")
	want := published()
	if len(want) != 2 {
		t.Fatalf("published rules = %v, want two", want)
	}

	confirm, rollback, _ := firewallRollbackFiles(d.cfg.StatePath)
	marker := mustRead(t, confirm)
	firewallDeadmanMu.Lock()
	err = restoreFirewallRollback(confirm, rollback, marker)
	firewallDeadmanMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := published(); !maps.Equal(got, want) {
		t.Fatalf("other table after the rollback = %v, want %v", got, want)
	}
	after, err := d.fwEngine.RulesetSnapshot()
	if err != nil || after.Current != before {
		t.Fatalf("CSM's table was not restored: err=%v", err)
	}
}

func TestKernelRollbackAcrossUpgrade(t *testing.T) {
	isolatedNetns(t)
	path := os.Getenv("PATH")
	_, confirm, rollback, _, _ := setupFirewallDeadmanState(t)
	t.Setenv("PATH", path)
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	conn.AddTable(&nftables.Table{Name: "csm_chal", Family: nftables.TableFamilyINet})
	conn.AddTable(&nftables.Table{Name: "csm", Family: nftables.TableFamilyINet})
	if err = conn.Flush(); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, confirm, "pending")
	writeTestFile(t, rollback, "flush ruleset\ntable ip other {\n}\n"+
		"table inet csm {\n\tchain saved {\n\t\taccept comment \"a\n}\nb\"\n\t}\n}\n")
	firewallDeadmanMu.Lock()
	err = restoreFirewallRollback(confirm, rollback, []byte("pending"))
	firewallDeadmanMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ListChain(&nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}, "saved"); err != nil {
		t.Fatal(err)
	}
	tables, err := conn.ListTables()
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]nftables.TableFamily)
	for _, table := range tables {
		got[table.Name] = table.Family
	}
	want := map[string]nftables.TableFamily{"csm": nftables.TableFamilyINet, "csm_chal": nftables.TableFamilyINet}
	if len(tables) != len(want) || !maps.Equal(got, want) {
		t.Fatalf("tables after rollback = %v, want %v", got, want)
	}
}

// The saved and live tables can independently be absent. Exercise the
// reset on an empty namespace and when a candidate created the table.
func TestKernelRollbackMissingTable(t *testing.T) {
	isolatedNetns(t)
	path := os.Getenv("PATH")
	_, _, rollback, _, _ := setupFirewallDeadmanState(t)
	t.Setenv("PATH", path)
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}
	snapshot := func() {
		t.Helper()
		if err := writeFirewallRollbackFile(rollback); err != nil {
			t.Fatal(err)
		}
	}
	restore := func(wantPresent bool) {
		t.Helper()
		cmd, err := firewallRollbackCommand(rollback)
		if err != nil {
			t.Fatal(err)
		}
		firewallDeadmanMu.Lock()
		err = restoreFirewallKernel(rollback, cmd, func() {})
		firewallDeadmanMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		tables, err := conn.ListTables()
		if err != nil {
			t.Fatal(err)
		}
		if wantPresent {
			if len(tables) != 1 || tables[0].Name != table.Name || tables[0].Family != table.Family {
				t.Fatal("rollback did not recreate inet csm")
			}
		} else if len(tables) != 0 {
			t.Fatal("rollback left a table in an initially empty namespace")
		}
	}
	snapshot()
	restore(false)
	conn.AddTable(table)
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	restore(false)
	conn.AddTable(table)
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	snapshot()
	conn.DelTable(table)
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	restore(true)
}
