package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
)

type firewallEffects struct {
	save, intent, kernel bool
}

// A batch can be queued on a shared connection and flushed by another
// caller. Also watch direct netlink and command paths, and file replacement
// outside writeStateLocked (including a clock reset).
func (e *firewallEffects) add(name string) {
	switch name {
	case firewallStateRef, "writeStateLocked", "writeFirewallStateJSON", "ReplaceFirewallState", "ResetFirewallClock",
		"AtomicWrite", "AtomicWriteJSON", "WriteFile", "OpenFile", "Create",
		"Rename", "Renameat", "Renameat2", "RenameTo", "ExchangeTo", "ReplaceTo", "Remove", "RemoveAll",
		"Unlink", "Unlinkat", "Truncate", "Write", "WriteAt", "WriteConfig", "ReplaceConfig":
		e.save = true
	case "BeginFirewallAction":
		e.intent = true
	case nftCommandRef, "Flush", "Execute", "Send", "SendMessages", "Sendto", "Sendmsg", "SendmsgN",
		"Command", "CommandContext", "CombinedOutput", "Output", "Run", "RunContext", "RunContextStdout", "Start":
		e.kernel = true
	default:
		e.kernel = e.kernel || nftMutation(name)
	}
}

// These names also identify queued changes outside the engine. Flush alone
// is ambiguous there (logs, buffers and stores all have one).
func nftMutation(name string) bool {
	switch name {
	case "FlushChain", "FlushRuleset", "FlushSet", "FlushTable",
		"AddChain", "AddFlowtable", "AddObj", "AddObject", "AddRule", "AddSet", "AddTable",
		"CreateTable", "DelChain", "DelFlowtable", "DelRule", "DelSet", "DelTable",
		"DeleteObject", "GetObjReset", "InsertRule", "ReplaceRule", "ResetNamedObjects",
		"ResetObject", "ResetObjects", "SetAddElements", "SetDeleteElements":
		return true
	}
	return strings.HasPrefix(name, "NFT_MSG_NEW") || strings.HasPrefix(name, "NFT_MSG_DEL") ||
		strings.HasPrefix(name, "NFT_MSG_DESTROY") || (strings.HasPrefix(name, "NFT_MSG_") && strings.HasSuffix(name, "_RESET"))
}

func firewallBinding(expr ast.Expr) string {
	switch v := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return v.Sel.Name
	case *ast.IndexExpr:
		return firewallBinding(v.X)
	case *ast.StarExpr:
		return firewallBinding(v.X)
	}
	return ""
}

type firewallGraph map[string]map[string]bool

func (g firewallGraph) effects(name string) firewallEffects {
	var effects firewallEffects
	seen := map[string]bool{}
	var walk func(string)
	walk = func(from string) {
		for next := range g[from] {
			if !seen[next] {
				seen[next] = true
				effects.add(next)
				walk(next)
			}
		}
	}
	walk(name)
	return effects
}

// A package initializer can change the firewall without an exported caller.
// A stored closure runs only when a caller invokes it.
func firewallInitializer(spec *ast.ValueSpec) bool {
	called := false
	ast.Inspect(spec, func(node ast.Node) bool {
		switch node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			called = true
		}
		return !called
	})
	return called
}

// A callback field can use a function type defined in a different file.
// Follow those names too, without linking ordinary data fields like Error
// and After to every method of the same name.
type firewallTypeUses map[string][]string

func (uses firewallTypeUses) register(name string, typ ast.Expr) {
	switch typ := ast.Unparen(typ).(type) {
	case *ast.FuncType:
		uses["func"] = append(uses["func"], name)
	case *ast.Ident:
		uses[typ.Name] = append(uses[typ.Name], name)
	case *ast.ArrayType:
		uses.register(name, typ.Elt)
	case *ast.MapType:
		uses.register(name, typ.Value)
	case *ast.ChanType:
		uses.register(name, typ.Value)
	case *ast.IndexExpr:
		uses.register(name, typ.X)
	case *ast.IndexListExpr:
		uses.register(name, typ.X)
	case *ast.StarExpr:
		uses.register(name, typ.X)
	}
}

func (uses firewallTypeUses) collect(typ string, names map[string]bool) {
	for _, name := range uses[typ] {
		if !names[name] {
			names[name] = true
			uses.collect(name, names)
		}
	}
}

// Keep every possible source for a callback. Multiple results can come
// from one call, and a table or channel can hand on any stored value.
func firewallAssignments(body ast.Node, assignments map[string][]ast.Expr) {
	bind := func(dst ast.Expr, values ...ast.Expr) {
		if name := firewallBinding(dst); name != "" {
			assignments[name] = append(assignments[name], values...)
		}
	}
	for node := range ast.Preorder(body) {
		switch a := node.(type) {
		case *ast.AssignStmt:
			if a.Tok == token.ASSIGN {
				for _, lhs := range a.Lhs {
					bind(lhs, a.Rhs...)
				}
			}
		case *ast.KeyValueExpr:
			bind(a.Key, a.Value)
		case *ast.SendStmt:
			bind(a.Chan, a.Value)
		}
	}
}

// Merge all declarations of the same name across receivers and build tags.
// Package variables can hold a method expression or a whole table of handlers.
func firewallMutationPaths(t *testing.T, dir string) (map[string]firewallEffects, map[string]bool) {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	uses := firewallGraph{}
	initializers := map[string]bool{"init": true}
	fields, aliases := firewallTypeUses{}, firewallTypeUses{}
	methods := map[string][]string{}
	callbacks := map[string]bool{}
	assignments := map[string][]ast.Expr{}
	fset := token.NewFileSet()
	for _, file := range files {
		base := file.Name()
		if file.IsDir() || !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, base), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for node := range ast.Preorder(f) {
			switch n := node.(type) {
			case *ast.TypeSpec:
				fields.register(n.Name.Name, n.Type)
				if n.Assign.IsValid() {
					target := firewallBinding(n.Type)
					aliases[target] = append(aliases[target], n.Name.Name)
				}
			case *ast.FuncDecl:
				if n.Recv != nil && n.Name.IsExported() {
					recv := firewallBinding(n.Recv.List[0].Type)
					methods[recv] = append(methods[recv], n.Name.Name)
				}
			case *ast.StructType:
				for _, field := range n.Fields.List {
					for _, id := range field.Names {
						fields.register(id.Name, field.Type)
					}
				}
			}
		}
		firewallDeclarations("internal/firewall/"+base, f, func(site string, body ast.Node) {
			name := firewallSiteName(site)
			if spec, ok := body.(*ast.ValueSpec); ok {
				callbacks[name] = true
				if firewallInitializer(spec) {
					initializers[name] = true
				}
			}
			if uses[name] == nil {
				uses[name] = map[string]bool{}
			}
			refs := firewallReferences(t, fset, body)
			for i, ref := range refs {
				next := firewallReferenceName(ref)
				// DynDNS is an engine client in this package. Its calls
				// are already classified at the resolver's cleanup sites.
				if (site == "internal/firewall/dyndns.go:DynDNSResolver.applyAnswer" && ref == "d.engine.AllowIP") ||
					(site == "internal/firewall/dyndns.go:DynDNSResolver.dropStale" && ref == "d.engine.RemoveAllowIPBySource") {
					continue
				}
				if !nonFirewallReferences.excludes(site, refs, i) {
					uses[name][next] = true
				}
			}
			firewallAssignments(body, assignments)
		})
	}
	// A callback can be installed after declaration, including from init.
	fields.collect("func", callbacks)
	for name := range callbacks {
		for _, rhs := range assignments[name] {
			if uses[name] == nil {
				uses[name] = map[string]bool{}
			}
			for _, ref := range firewallReferences(t, fset, rhs) {
				uses[name][firewallReferenceName(ref)] = true
			}
		}
	}
	for _, name := range []string{"writeStateLocked", "beginActionLocked"} {
		if uses[name] == nil {
			t.Fatalf("the engine has no %s; update this test", name)
		}
	}
	paths := map[string]firewallEffects{}
	for name := range uses {
		if ast.IsExported(name) || initializers[name] {
			paths[name] = uses.effects(name)
		}
	}
	// Reflection only sees the active build. Include declared methods on
	// every platform, including those declared through an alias.
	receivers := map[string]bool{"Engine": true}
	aliases.collect("Engine", receivers)
	declared := map[string]bool{}
	for recv := range receivers {
		for _, name := range methods[recv] {
			declared[name] = true
		}
	}
	return paths, declared
}

// The syntax walk cannot see through an opaque callback or an external
// helper. Account for the rest of the compiled Engine method set too,
// including promoted methods. These do not replace rows or kernel rules.
var firewallNonMutating = []string{
	"AppliedRuleset", "AttachJournal", "AutoBlockSoftAllowed", "BlockActionIDsForStartup",
	"BlockActionsUnproven", "BlockAdmissionSnapshot", "BlockProtected", "BlockedCount",
	"BlockedEntries", "BlockedSubnetCovering", "BlockedSubnets", "CaptureRuleset", "CheckBlockBatch",
	"CheckBlockBatchEffects", "ClockHeld", "CloudflareCovers", "CloudflareIPs",
	"CompareOpenActions", "Config", "DropInfraResolved", "FinishOpenActions",
	"HeldBlockActions", "HoldBlockBatches", "HoldClock", "IsAllowed", "IsBlocked",
	"IsBlockedLive", "IsSubnetBlocked", "JournalError", "LeaseNow", "LiveBlockedSet",
	"LockedLocalPortUIDs", "LockedLocalPorts", "ProbeBlockState", "ReportProtection",
	"ResolvedInfraIPs", "ResyncBlockGate", "RuleCounts", "RulesetSnapshot", "SMTPRestriction",
	"SetBlockActionsUnproven", "SetBootClock", "SetCloudflareRanges", "SetConfig",
	"SetDOSExemptProviderNets", "SetDryRunEnabledFunc", "SetDryRunRecorder", "SetLeaseFloor",
	"SetOperatorReleaseHook", "SetShutdownContext", "SetSoftAllowChecker", "SetVerdictAsker",
	"SettleOpenActions", "Status", "UpdateInfraResolved", "ValidateSubnetBlock",
}

func TestFirewallMutationsHaveRecorders(t *testing.T) {
	paths, methods := firewallMutationPaths(t, filepath.Join(repoRootFromSource(t), "internal/firewall"))
	engine := reflect.TypeFor[*firewall.Engine]()
	for i := range engine.NumMethod() {
		methods[engine.Method(i).Name] = true
	}
	for name := range methods {
		if firewallMutations[name] == "" && !slices.Contains(firewallNonMutating, name) {
			t.Errorf("classify Engine.%s as a mutation with a recorder or as non-mutating", name)
		}
	}
	for _, name := range firewallNonMutating {
		if !methods[name] || firewallMutations[name] != "" {
			t.Errorf("stale or conflicting non-mutating method %s", name)
		}
	}
	for name, reached := range paths {
		if !reached.save && !reached.intent && !reached.kernel {
			if _, listed := firewallMutations[name]; listed {
				t.Errorf("firewallMutations lists %s, which changes nothing", name)
			}
			continue
		}
		recorder, listed := firewallMutations[name]
		if !listed {
			t.Errorf("%s changes the firewall but names no recorder", name)
			continue
		}
		switch recorder {
		case recordJournal, recordExpiry: // expiry shares the path and is skipped there
			if !reached.intent {
				t.Errorf("%s is listed as %s but has no path to BeginFirewallAction", name, recorder)
			}
		case recordLedger, recordStartup, recordRefresh:
			if reached.intent {
				t.Errorf("%s is listed as %s but opens a journal record", name, recorder)
			}
		default:
			t.Errorf("%s names %q, which is not a recorder", name, recorder)
		}
	}
	for name := range firewallMutations {
		if _, ok := paths[name]; !ok {
			t.Errorf("firewallMutations lists %s, which the engine does not have", name)
		}
	}
}
