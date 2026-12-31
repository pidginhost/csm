package checks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFirewallMutationCoverage(t *testing.T) {
	// Several classes share the same storage and kernel helpers. Reachability
	// alone cannot tell an expiry from an ordinary journaled removal.
	groups := map[string][]string{
		recordJournal: {"Apply", "RestoreRuleset"},
		recordLedger:  {"ApplyBlockBatch", "LiftBlockActions", "MarkBlockActionsUnverified", "RetireBlockActions"},
		recordExpiry:  {"CleanExpiredAllows", "CleanExpiredSubnets"},
		recordStartup: {"FinishClockReset", "FinishClockResetFromCopies", "ReleaseClock", "RemoveBlockActionRows", "RetimeBlocks", "SettleHeldRows"},
		recordRefresh: {"RefreshChangedCountrySets", "RefreshCountrySets", "RefreshDOSExemptSets", "UpdateCloudflareSet"},
	}
	for recorder, names := range groups {
		for _, name := range names {
			if got := firewallMutations[name]; got != recorder {
				t.Errorf("%s names %q, want %q", name, got, recorder)
			}
		}
	}
	for name, recorder := range firewallMutations {
		if recorder != recordJournal && !slices.Contains(groups[recorder], name) {
			t.Errorf("%s claims an unreviewed exception to the journal: %s", name, recorder)
		}
	}
}

func TestFirewallRecorderPaths(t *testing.T) {
	dir := t.TempDir()
	for file, source := range map[string]string{
		"engine.go": `package firewall
type Engine struct {
	conn *Conn
	persist func(*Engine)
	replace writeCallback
	commit handler[*Engine]
	pending chan writeCallback
}
type Alias = Engine
func (e *Engine) writeStateLocked() {}
func (e *Engine) beginActionLocked() { e.journal.BeginFirewallAction() }
func (e *Engine) Direct() { e.writeStateLocked() }
func (e *Alias) Aliased() { e.Direct() }
func (e (*Engine)) Parenthesized() { e.Direct() }
func (e *Engine) Indirect() { send(e) }
func (e *Engine) Stored() { callbacks[0](e) }
func (e *Engine) ViaInit() { later(e) }
func (e *Engine) ViaField() { e.persist(e) }
func (e *Engine) ViaNamedField() { e.replace(e) }
func (e *Engine) ViaGenericField() { e.commit(e) }
func (e *Engine) ViaChannel() { (<-e.pending)(e) }
func (e *Engine) ViaTable() { table["save"](e) }
func (e *Engine) Journal() { start(e) }
func (e *Engine) Read() { os.ReadFile("state.json") }
`,
		"callbacks.go": `package firewall
type writeCallback func(*Engine)
type handler[T any] func(T)
var send = func(e *Engine) { e.conn.Flush() }
var callbacks = []func(*Engine){(*Engine).Direct}
var first, start = pair(nil, (*Engine).beginActionLocked)
var later func(*Engine)
var table = make(map[string]func(*Engine))
func init() { later = send }
func fillTable() { table["save"] = (*Engine).writeStateLocked }
func install(e *Engine) { e.persist = (*Engine).Direct }
func setup(e *Engine) { e.commit = (*Engine).Direct }
func dispatch(e *Engine) { e.pending <- (*Engine).Direct }
func build() *Engine { return &Engine{replace: (*Engine).Direct} }
var Exported = (*Engine).Direct
func Reset() { atomicio.AtomicWriteJSON(path, 0600, rows) }
`,
		"other_linux.go": `package firewall
func (e *Engine) Replace() { writeFirewallStateJSON(path, 0600, rows) }
func (e *Engine) Write() { os.WriteFile(path, data, 0600) }
func (e *Engine) Move() { os.Rename(tmp, path) }
func (e *Engine) Exchange() { dir.ExchangeTo(tmp, dir, name) }
func (e *Engine) Relocate() { dir.RenameTo(tmp, dir, name) }
func (e *Engine) Persist() { storage.Store(filepath.Join(dir, "state.json"), rows) }
func (e *Engine) Queue() { e.conn.SetAddElements(set, elements) }
func (e *Engine) CommandLine() { exec.CommandContext(ctx, executable, "-f", path).Run() }
func (e *Engine) External() { runTool("nft", "-f", path) }
func (e *Engine) Netlink() { socket.Execute(msg) }
func (e *Engine) Restore() { cmd.Output() }
func init() { updateKernel() }
func updateKernel() { e.conn.Flush() }
var result = os.Remove(path)
`,
		"engine_other.go": `package firewall
type Alternate = Alias
func (e *Engine) Other() { e.conn.Flush() }
func (e *Alternate) Opaque(commit func() error) error { return commit() }
`,
		"fixture_test.go": `package firewall
func (e *Engine) TestOnly() { e.conn.Flush() }
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, methods := firewallMutationPaths(t, dir)
	for _, name := range []string{"Direct", "Aliased", "Parenthesized", "Other", "Opaque"} {
		if !methods[name] {
			t.Errorf("missing Engine.%s from the method inventory", name)
		}
	}
	if methods["Reset"] || methods["TestOnly"] {
		t.Errorf("free function or test method in Engine inventory: %v", methods)
	}
	for want, names := range map[firewallEffects][]string{
		{save: true}: {
			"Direct", "Aliased", "Parenthesized", "Stored", "ViaField", "ViaNamedField", "ViaTable", "ViaGenericField", "ViaChannel",
			"Exported", "Reset", "Replace", "Write", "Move", "Exchange", "Relocate", "Persist", "result",
		},
		{kernel: true}: {"Indirect", "ViaInit", "Queue", "CommandLine", "External", "Netlink", "Restore", "Other", "init"},
		{intent: true}: {"Journal"},
		{}:             {"Read"},
	} {
		for _, name := range names {
			if effects, ok := got[name]; !ok || effects != want {
				t.Errorf("%s found=%v effects=%+v, want %+v", name, ok, effects, want)
			}
		}
	}
	if _, ok := got["TestOnly"]; ok {
		t.Error("test-only methods must stay out of the production inventory")
	}
}

func TestFirewallDirectChangesOutsideEngine(t *testing.T) {
	root := t.TempDir()
	const file = "changes.go"
	const source = `package sample
import nf "github.com/google/nftables"
func flush(c *nf.Conn) { c.Flush() }
func replace() { atomicio.AtomicWrite(filepath.Join(dir, "firewall", "state.json"), 0600, rows) }
func remove() { os.Remove(dir + "/firewall/state.json") }
func swap() { os.Rename(tmp, firewallDir + "/state.json") }
func restore() { exec.CommandContext(ctx, "/usr/sbin/nft", "-f", path).Run() }
func queue() { conn.SetDeleteElements(set, elements) }
func raw() { socket, _ := netlink.Dial(unix.NETLINK_NETFILTER, nil); socket.Execute(msg) }
func message() { issue(unix.NFT_MSG_DELRULE) }
func rollback() { restoreFirewallStateSnapshot(path) }
func replay() { restoreFirewallKernel(path, cmd) }
func archive() { store.SaveReplaceList(path, steps) }
`
	if err := os.WriteFile(filepath.Join(root, file), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	sites := firewallMutationSites(firewallCallers(t, root), firewallSites, nil)
	for name, want := range map[string]string{
		"replace": firewallStateRef, "remove": firewallStateRef, "swap": firewallStateRef, "restore": nftCommandRef,
		"queue": "SetDeleteElements", "raw": "NETLINK_NETFILTER", "message": "NFT_MSG_DELRULE",
		"flush":    "Flush",
		"rollback": "restoreFirewallStateSnapshot", "replay": "restoreFirewallKernel", "archive": "SaveReplaceList",
	} {
		if got := sites[file+":"+name]; !slices.Equal(got, []string{want}) {
			t.Errorf("%s references %v, want %s", name, got, want)
		}
	}
}

func TestFirewallReadExceptionsDoNotHideWrites(t *testing.T) {
	root := t.TempDir()
	for file, source := range map[string]string{
		"internal/alert/filter.go": `package alert
func loadFirewallStateFile() {
	path := filepath.Join(dir, "firewall", "state.json")
	os.ReadFile(path)
	atomicio.AtomicWrite(path, 0600, rows)
}`,
		"internal/checks/hardening_audit.go": `package checks
func auditFirewall() { auditRunCmd("nft", "flush", "ruleset") }`,
	} {
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sites := firewallMutationSites(firewallCallers(t, root), firewallSites, nonFirewallReferences)
	for site, want := range map[string]string{
		"internal/alert/filter.go:loadFirewallStateFile":   firewallStateRef,
		"internal/checks/hardening_audit.go:auditFirewall": nftCommandRef,
	} {
		if !slices.Equal(sites[site], []string{want}) {
			t.Errorf("%s references %v, want %s", site, sites[site], want)
		}
	}
}

func TestFirewallCallersIncludeFirewallHelpers(t *testing.T) {
	root := t.TempDir()
	paths := []string{"internal/firewall/helper.go", "internal/firewall/rollback/helper.go", "cmd/helper.go", "helper.go"}
	for _, path := range paths {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o700); err != nil {
			t.Fatal(err)
		}
		const source = "package sample\nfunc call() { engine.ApplyBlockBatch(nil) }\n"
		if err := os.WriteFile(filepath.Join(root, path), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sites := firewallMutationSites(firewallCallers(t, root), nil, nil)
	for _, path := range paths {
		if !slices.Equal(sites[path+":call"], []string{"ApplyBlockBatch"}) {
			t.Errorf("missing firewall caller in %s: %v", path, sites)
		}
	}
}

func TestFirewallRecorderBoundaries(t *testing.T) {
	const (
		apply = "internal/admissionowner/execute.go:Owner.execute"
		gate  = "internal/daemon/firewall_startup.go:gateFirewallRows"
	)
	for _, tc := range []struct {
		site, class, method string
		want                bool
	}{
		{apply, siteExecutor, "ApplyBlockBatch", true},
		{apply, siteExecutor, "LiftBlockActions", false},
		{apply, siteManual, "ApplyBlockBatch", false},
		{gate, siteFunnel, "MarkBlockActionsUnverified", true},
		{gate, siteFunnel, "ApplyBlockBatch", false},
		{gate, siteFunnel, "RetireBlockActions", false},
		{gate, siteFunnel, "CleanExpiredAllows", false},
		{gate, siteFunnel, "RefreshCountrySets", false},
		{"internal/daemon/daemon.go:Daemon.heartbeat", siteCleanup, "RemoveBlockActionRows", false},
		{"internal/daemon/daemon.go:Daemon.heartbeat", siteCleanup, "BlockIP", false},
		{"internal/daemon/daemon.go:Daemon.applyIncidentBlock", "incident,incident_spray", "ApplyBlock", true},
		{"internal/daemon/daemon.go:Daemon.applyIncidentBlock", "incident,incident_spray", "BlockIP", false},
		{"internal/daemon/daemon.go:Daemon.heartbeat", siteCleanup, "LiftBlockActions", false},
		{"internal/daemon/daemon.go:Daemon.heartbeat", siteExecutor, "ApplyBlockBatch", false},
		{"internal/daemon/daemon.go:Daemon.heartbeat", siteManual, "CleanExpiredAllows", false},
		{gate, "scan", "RemoveBlockActionRows", false},
		{"internal/daemon/country_lists.go:Daemon.refreshCountrySets", "scan", "RefreshCountrySets", false},
		{gate, siteFunnel, firewallStateRef, false},
		{gate, siteFunnel, "SetAddElements", false},
		{gate, siteFunnel, "restoreFirewallKernel", false},
		{"internal/daemon/control_firewall_batch.go:ControlListener.handleFirewallRestart", siteManual, nftCommandRef, false},
		{"cmd/csm/restore.go:commitBackupRestore", siteManual, "SaveReplaceList", true},
		{"cmd/csm/restore.go:commitBackupRestore", siteCleanup, "SaveReplaceList", false},
	} {
		if got := firewallRecorderSite(tc.site, tc.class, tc.method); got != tc.want {
			t.Errorf("%s (%s) calling %s allowed=%v, want %v", tc.site, tc.class, tc.method, got, tc.want)
		}
	}
}

func TestFirewallCallersReferenceForms(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"direct", `engine.BlockIP()`, "BlockIP"},
		{"method value", `saved := engine.BlockIP; saved()`, "BlockIP"},
		{"method expression", `saved := (*firewall.Engine).BlockIP; saved(engine)`, "BlockIP"},
		{"struct method", `saved := holder{run: engine.BlockIP}; saved.run()`, "BlockIP"},
		{"stored closure", `saved := func() { engine.BlockIP() }; saved()`, "BlockIP"},
		{"interface wrapper", `wrapped := interface{ BlockIP() }(engine); wrapped.BlockIP()`, "BlockIP"},
		{"funnel call", `ApplyBlock()`, "ApplyBlock"},
		{"funnel argument", `register((ApplyBlock))`, "ApplyBlock"},
		{"funnel assignment", `saved := ApplyBlock; saved()`, "ApplyBlock"},
		{"funnel declaration", `var saved = ApplyBlock; saved()`, "ApplyBlock"},
		{"funnel return", `return ApplyBlock`, "ApplyBlock"},
		{"funnel struct", `saved := holder{run: ApplyBlock}; saved.run()`, "ApplyBlock"},
		{"funnel slice", `saved := []func(){ApplyBlock}; saved[0]()`, "ApplyBlock"},
		{"funnel map", `saved := map[string]func(){"run": ApplyBlock}; saved["run"]()`, "ApplyBlock"},
		{"funnel channel", `queue <- ApplyBlock`, "ApplyBlock"},
		{"generic funnel", `saved := ApplyBlock[Target]; saved()`, "ApplyBlock"},
		{"generic funnel arguments", `saved := ApplyBlock[Target, Result]; saved()`, "ApplyBlock"},
		{"iterator funnel", `for range ApplyBlock {}`, "ApplyBlock"},
		{"callback address", `saved := &deferredBlock; (*saved)()`, "deferredBlock"},
		{"callback pointer", `(*callbackPtr)()`, "callbackPtr"},
		{"callback assertion", `anyCallback.(func())()`, "anyCallback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{"internal/sample", "cmd"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := "internal/sample/site.go"
			if err := os.WriteFile(filepath.Join(root, path), []byte("package sample\nfunc site() { "+tc.body+" }\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			calls := firewallCallers(t, root)
			if !slices.ContainsFunc(calls[path+":site"], func(ref string) bool { return firewallReferenceName(ref) == tc.want }) {
				t.Fatalf("site references %v; missing %s", calls[path+":site"], tc.want)
			}
		})
	}
}

func TestFirewallSharedHelpersExposeNewCallers(t *testing.T) {
	// These helpers do not establish an operator request themselves. A
	// future automatic caller must be classified at its own entry point.
	for _, site := range []string{
		"internal/blockop/blockop.go:Action.BlockAddress",
		"internal/blockop/blockop.go:Action.UnblockAddress",
		"internal/blockop/blockop.go:ForceBlock",
		"internal/daemon/control_firewall_batch.go:applyFirewallDeadmanPrepared",
		"internal/daemon/control_firewall_batch.go:restoreFirewallRollback",
		"internal/daemon/control_firewall_batch.go:attemptFirewallRollbackLocked",
		"internal/daemon/firewall_startup.go:gateFirewallRows",
		"internal/daemon/firewall_startup.go:settleHeldFirewallRows",
		"internal/webui/block_lifetime.go:Server.blockIPPreservingLifetime",
		"internal/webui/block_lifetime.go:Server.blockIPForUndo",
		"internal/webui/block_lifetime.go:Server.unblockIPForUndo",
		"internal/webui/block_lifetime.go:Server.undoSnapshotBlocks",
		"internal/webui/threat_api.go:Server.releaseIP",
		"internal/webui/threat_api.go:Server.releaseIPLocked",
		"internal/webui/undo_api.go:Server.undoBulkBlock",
		"internal/webui/undo_api.go:Server.undoBulkWhitelist",
	} {
		const caller = "internal/sample/site.go:automatic"
		name := firewallReferenceName(site[strings.LastIndex(site, ":")+1:])
		got := firewallMutationSites(map[string][]string{caller: {name}}, firewallSites, nil)
		if !slices.Equal(got[caller], []string{name}) {
			t.Errorf("new caller of %s escaped classification: %v", site, got)
		}
	}
}

func TestFirewallCallersNameStoredFunctions(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"internal/sample", "cmd"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const path = "internal/sample/site.go"
	const source = `package sample
var deferredBlock = func() { engine.BlockIP() }
var apply = (*firewall.Engine).Apply
var first, second = split(engine.BlockIP)
`
	if err := os.WriteFile(filepath.Join(root, path), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := firewallCallers(t, root)
	for site, want := range map[string]string{"deferredBlock": "BlockIP", "apply": "Apply", "first": "BlockIP", "second": "BlockIP"} {
		if !slices.ContainsFunc(calls[path+":"+site], func(ref string) bool { return firewallReferenceName(ref) == want }) {
			t.Errorf("%s references %v; missing %s", site, calls[path+":"+site], want)
		}
	}
}

func TestFirewallNameCollisionsDoNotHideMutations(t *testing.T) {
	const site = "internal/sample/site.go:site"
	unrelated := firewallExclusions{site: {"settings.Apply": {1, "settings transaction"}}}
	for _, tc := range []struct {
		refs, want []string
	}{
		{[]string{"settings.Apply"}, nil},
		{[]string{"settings.Apply", "settings.Apply"}, []string{"Apply"}},
		{[]string{"settings.Apply", "engine.Apply"}, []string{"Apply"}},
		{[]string{"settings.Apply", "engine.BlockIP"}, []string{"BlockIP"}},
	} {
		got := firewallMutationSites(map[string][]string{site: tc.refs}, nil, unrelated)
		if !slices.Equal(got[site], tc.want) {
			t.Errorf("references %v produce %v; want %v", tc.refs, got[site], tc.want)
		}
	}
}

func TestFirewallFunnelsReachInterfaceCallers(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"internal/sample", "cmd"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const path = "internal/sample/site.go"
	const source = `package sample
type Wrapper struct { engine *Engine }
func (w *Wrapper) Deny() { w.engine.BlockIP() }
func automatic(w interface { Deny() }) { saved := holder{run: w.Deny}; saved.run() }
var deferredBlock = func() { engine.BlockIP() }
func later() { deferredBlock() }
`
	if err := os.WriteFile(filepath.Join(root, path), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	classes := map[string]firewallRoute{path + ":Wrapper.Deny": via(siteFunnel, "BlockIP"), path + ":deferredBlock": via(siteFunnel, "BlockIP")}
	sites := firewallMutationSites(firewallCallers(t, root), classes, nil)
	want := map[string][]string{
		path + ":Wrapper.Deny":  {"BlockIP"},
		path + ":automatic":     {"Deny"},
		path + ":deferredBlock": {"BlockIP"},
		path + ":later":         {"deferredBlock"},
	}
	if len(sites) != len(want) {
		t.Fatalf("sites = %v; want %v", sites, want)
	}
	for site, refs := range want {
		if !slices.Equal(sites[site], refs) {
			t.Errorf("%s = %v; want %v", site, sites[site], refs)
		}
	}
}
