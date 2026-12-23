package state

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/sourcewalk"
)

func openTestState(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rawValue(t *testing.T, s *Store, key, want string) {
	t.Helper()
	got, ok := s.GetRaw(key)
	if got != want || ok != (want != "") {
		t.Errorf("%s = %q (present %v), want %q", key, got, ok, want)
	}
}

func TestSetBaselineKeepsInternalState(t *testing.T) {
	s := openTestState(t, t.TempDir())
	s.SetRaw("_shadow_hash", "reference")
	s.SetRaw("_ssh_login_follow", "position")
	s.SetRaw("_from_a_newer_release", "value")
	s.MarkThrottledRan("perf_wp_cron")
	s.Update([]alert.Finding{{Check: "old", Message: "alert"}})
	s.SetBaseline(nil)

	rawValue(t, s, "_shadow_hash", "reference")
	rawValue(t, s, "_ssh_login_follow", "position")
	rawValue(t, s, "_from_a_newer_release", "value")
	if !s.ThrottleAllows("perf_wp_cron", 60) {
		t.Error("the next scan still waits out an interval from before the baseline")
	}
	if _, ok := s.EntryForKey("old:alert"); ok {
		t.Error("alert state survived the baseline")
	}
}

func TestBaselineScanRecordsReferencesAgain(t *testing.T) {
	dir := t.TempDir()
	s := openTestState(t, dir)
	for key, value := range map[string]string{
		"_shadow_hash": "old", "_mysql_super_users": "old", "_ssh_login_follow": "position",
		"_kmod_baseline_set": "old", "_kmod:gone": "old", "_kmod:kept": "old",
		"_crond:_baseline_complete": "old", "_crond:unread": "old",
	} {
		s.SetRaw(key, value)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}

	scan := s.BeginBaseline()
	rawValue(t, scan, "_shadow_hash", "")
	rawValue(t, scan, "_ssh_login_follow", "position")
	scan.SetRaw("_shadow_hash", "new")
	scan.SetRaw("_kmod_baseline_set", "new")
	scan.SetRaw("_kmod:kept", "new")
	// Listing cron.d did not finish, so its marker is not written.
	scan.SetRaw("_crond:read", "new")
	if err := scan.SetRawAndSave("_ssh_login_follow", "next"); err != nil {
		t.Fatal(err)
	}

	// A daemon that stops here has not taken a baseline.
	halfway := openTestState(t, dir)
	rawValue(t, halfway, "_shadow_hash", "old")
	rawValue(t, halfway, "_kmod:gone", "old")
	rawValue(t, halfway, "_crond:read", "")
	rawValue(t, halfway, "_ssh_login_follow", "next")

	scan.SetBaseline(nil)
	for _, st := range []*Store{s, openTestState(t, dir)} {
		rawValue(t, st, "_shadow_hash", "new")
		rawValue(t, st, "_mysql_super_users", "old")
		rawValue(t, st, "_kmod:kept", "new")
		rawValue(t, st, "_kmod:gone", "")
		rawValue(t, st, "_crond:_baseline_complete", "old")
		rawValue(t, st, "_crond:unread", "old")
		rawValue(t, st, "_crond:read", "new")
		rawValue(t, st, "_ssh_login_follow", "next")
	}

	scan.SetRaw("_shadow_hash", "late")
	rawValue(t, s, "_shadow_hash", "new")
}

func TestAbandonBaselineRestoresReferences(t *testing.T) {
	s := openTestState(t, t.TempDir())
	s.SetRaw("_shadow_hash", "old")
	scan := s.BeginBaseline()
	scan.SetRaw("_shadow_hash", "new")
	scan.SetRaw("_kmod:late", "new")

	rawValue(t, s, "_shadow_hash", "old")
	rawValue(t, s, "_kmod:late", "")
}

func TestBaselineRulesAreComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, rule := range baselineRules {
		if seen[rule.key] {
			t.Errorf("%s has two rules", rule.key)
		}
		seen[rule.key] = true
		if !strings.HasPrefix(rule.key, "_") || rule.reason == "" {
			t.Errorf("%q needs an internal key and a reason", rule.key)
		}
	}
	for _, rule := range baselineRules {
		if marker, ok := baselineRuleFor(rule.listedBy); rule.listedBy != "" && (!ok || marker.action != baselineRecord) {
			t.Errorf("%s names %s, which the baseline scan does not record", rule.key, rule.listedBy)
		}
	}

	written := map[string]string{throttleKey("*"): "throttle slots"}
	for _, dir := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, sourcewalk.IgnoreVanished(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return err
			}
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			keys, err := writtenRawKeys(path)
			for key, site := range keys {
				written[key] = site
			}
			return err
		}))
		if err != nil {
			t.Fatal(err)
		}
	}
	used := map[string]bool{}
	for key, site := range written {
		rule, ok := baselineRuleFor(key)
		if !ok {
			t.Errorf("%s writes %q: decide in baselineRules what a baseline does with it", site, key)
		}
		used[rule.key] = true
	}
	for _, rule := range baselineRules {
		if !used[rule.key] {
			t.Errorf("no code writes %s any more; remove its rule", rule.key)
		}
	}
}

// The gate is only as good as its reading of the source.
func TestWrittenRawKeysFollowsTheKey(t *testing.T) {
	const src = `package p
const direct, prefix = "_direct", "_prefix:"
func key(n string) string { return prefix + n }
func helper(st S, k string) { st.ClaimRawTimestamp(k, now, day) }
func f(st S, n string) {
	st.SetRaw(direct, "")
	local := fmt.Sprintf("_format:%s", n)
	st.SetRawAndSave(local, "")
	st.SetRaw(key(n), "")
	helper(st, "_argument")
}`
	got, err := writtenRawKeysIn(map[string]string{"p.go": src})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"_direct", "_prefix:*", "_format:*", "_argument"} {
		if _, ok := got[want]; !ok {
			t.Errorf("%q not found in %v", want, got)
		}
		delete(got, want)
	}
	if len(got) != 0 {
		t.Errorf("unexpected keys %v", got)
	}
	if _, err := writtenRawKeysIn(map[string]string{"p.go": "package p\nfunc f(st S) { st.SetRaw(pick(), \"\") }"}); err == nil {
		t.Error("a key that cannot be read must fail the gate")
	}
}

var rawWriters = []string{"SetRaw", "SetRawAndSave", "ClaimRawTimestamp", "setRawLocked"}

// rawKeySource resolves the keys a package writes. A key that is built at run
// time resolves to its constant prefix and a star.
type rawKeySource struct {
	fset  *token.FileSet
	files []*ast.File
	// values holds the package's constants and variables, funcs its functions.
	values map[string]ast.Expr
	funcs  map[string]*ast.FuncDecl
}

func writtenRawKeys(dir string) (map[string]string, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	files := map[string]string{}
	for _, path := range paths {
		if !strings.HasSuffix(path, "_test.go") {
			files[path] = ""
		}
	}
	return writtenRawKeysIn(files)
}

// writtenRawKeysIn takes sources by file name; an empty one is read from disk.
func writtenRawKeysIn(files map[string]string) (map[string]string, error) {
	p := rawKeySource{fset: token.NewFileSet(), values: map[string]ast.Expr{}, funcs: map[string]*ast.FuncDecl{}}
	for path, text := range files {
		var src any
		if text != "" {
			src = text
		}
		file, err := parser.ParseFile(p.fset, path, src, parser.SkipObjectResolution)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		p.files = append(p.files, file)
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				p.funcs[d.Name.Name] = d
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						for i, name := range v.Names {
							if i < len(v.Values) {
								p.values[name.Name] = v.Values[i]
							}
						}
					}
				}
			}
		}
	}
	keys := map[string]string{}
	err := p.eachCall(rawWriters, func(fn *ast.FuncDecl, call *ast.CallExpr) error {
		// The store's own writers hand their parameter on.
		if fn == nil || slices.Contains(rawWriters, fn.Name.Name) {
			return nil
		}
		found, err := p.resolve(fn, call.Args[0], 0)
		for _, key := range found {
			keys[key] = p.fset.Position(call.Pos()).String()
		}
		return err
	})
	return keys, err
}

// eachCall visits every call of a function or method with one of these names.
func (p *rawKeySource) eachCall(names []string, visit func(*ast.FuncDecl, *ast.CallExpr) error) error {
	var errs []error
	for _, file := range p.files {
		for _, decl := range file.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			ast.Inspect(decl, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && slices.Contains(names, calledName(call)) {
					errs = append(errs, visit(fn, call))
				}
				return true
			})
		}
	}
	return errors.Join(errs...)
}

func calledName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func (p *rawKeySource) resolve(fn *ast.FuncDecl, expr ast.Expr, depth int) ([]string, error) {
	fail := fmt.Errorf("%s: cannot tell which key is written; use a constant or a constant prefix", p.fset.Position(expr.Pos()))
	if depth > 8 {
		return nil, fail
	}
	switch e := expr.(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(e.Value)
		if err != nil {
			return nil, fail
		}
		return []string{text}, nil
	case *ast.BinaryExpr:
		prefixes, err := p.resolve(fn, e.X, depth+1)
		for i := range prefixes {
			prefixes[i] += "*"
		}
		return prefixes, err
	case *ast.CallExpr:
		if calledName(e) == "Sprintf" {
			formats, err := p.resolve(fn, e.Args[0], depth+1)
			for i := range formats {
				if prefix, _, built := strings.Cut(formats[i], "%"); built {
					formats[i] = prefix + "*"
				}
			}
			return formats, err
		}
		called := p.funcs[calledName(e)]
		if called == nil || called.Body == nil {
			return nil, fail
		}
		var keys []string
		var errs []error
		ast.Inspect(called.Body, func(n ast.Node) bool {
			if ret, ok := n.(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
				found, err := p.resolve(called, ret.Results[0], depth+1)
				keys, errs = append(keys, found...), append(errs, err)
			}
			return true
		})
		if len(keys) == 0 {
			errs = append(errs, fail)
		}
		return keys, errors.Join(errs...)
	case *ast.Ident:
		return p.resolveName(fn, e, depth, fail)
	}
	return nil, fail
}

// resolveName follows a local variable to its assignments, a parameter to the
// callers' arguments, and any other name to its package value.
func (p *rawKeySource) resolveName(fn *ast.FuncDecl, name *ast.Ident, depth int, fail error) ([]string, error) {
	var keys []string
	var errs []error
	local := false
	add := func(in *ast.FuncDecl, expr ast.Expr) {
		local = true
		found, err := p.resolve(in, expr, depth+1)
		keys, errs = append(keys, found...), append(errs, err)
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Lhs) == len(assign.Rhs) {
			for i, lhs := range assign.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == name.Name {
					add(fn, assign.Rhs[i])
				}
			}
		}
		return true
	})
	index := 0
	for _, field := range fn.Type.Params.List {
		for _, param := range field.Names {
			if param.Name == name.Name {
				local = true
				errs = append(errs, p.eachCall([]string{fn.Name.Name}, func(caller *ast.FuncDecl, call *ast.CallExpr) error {
					if caller == nil || index >= len(call.Args) {
						return fail
					}
					add(caller, call.Args[index])
					return nil
				}))
			}
			index++
		}
	}
	if value := p.values[name.Name]; value != nil && !local {
		add(fn, value)
	}
	if len(keys) == 0 {
		errs = append(errs, fail)
	}
	return keys, errors.Join(errs...)
}

func TestBaselineSaveFailureKeepsOldState(t *testing.T) {
	s := openTestState(t, t.TempDir())
	s.SetRaw("_shadow_hash", "old")
	scan := s.BeginBaseline()
	scan.SetRaw("_shadow_hash", "new")
	old := stateFileWriter
	t.Cleanup(func() { stateFileWriter = old })
	stateFileWriter = func(string, fs.FileMode, []byte) error { return fs.ErrPermission }
	if err := scan.CommitBaseline(nil); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("commit error = %v", err)
	}
	rawValue(t, s, "_shadow_hash", "old")
}

func TestBaselineDoesNotAcceptCarriedFinding(t *testing.T) {
	s := openTestState(t, t.TempDir())
	f := alert.Finding{Check: "unread", Message: "prior", ScanCarryForward: true}
	scan := s.BeginBaseline()
	scan.SetBaseline([]alert.Finding{f})
	f.ScanCarryForward = false
	if s.Acknowledged(f) {
		t.Fatal("unobserved finding was accepted")
	}
}

func TestBaselineKeepsCarriedAcknowledgement(t *testing.T) {
	s := openTestState(t, t.TempDir())
	f := alert.Finding{Check: "unread", Message: "prior"}
	s.SetBaseline([]alert.Finding{f})
	f.ScanCarryForward = true
	s.BeginBaseline().SetBaseline([]alert.Finding{f})
	f.ScanCarryForward = false
	if !s.Acknowledged(f) {
		t.Error("lost prior acknowledgement for unexamined finding")
	}
}

func TestBaselineWorkerCursors(t *testing.T) {
	s := openTestState(t, t.TempDir())
	s.SetRaw("_ssh_login_follow", "old")
	s.SetRaw("_wpcron_scan_cursor", "old")
	s.SetRaw("_perf_error_log_sizes", "old")
	scan := s.BeginBaseline()
	check := scan.BaselineCheck()
	rawValue(t, check, "_ssh_login_follow", "old")
	check.SetRaw("_ssh_login_follow", "new")
	check.DeleteRaw("_wpcron_scan_cursor")
	check.SetRaw("_perf_error_log_sizes", "new")
	rawValue(t, check, "_wpcron_scan_cursor", "")
	rawValue(t, s, "_ssh_login_follow", "old")
	rawValue(t, s, "_wpcron_scan_cursor", "old")
	s.SetRaw("_ssh_login_follow", "live")
	scan.AcceptCheck(check)
	scan.SetBaseline(nil)
	rawValue(t, s, "_ssh_login_follow", "live")
	rawValue(t, s, "_wpcron_scan_cursor", "")
	rawValue(t, s, "_perf_error_log_sizes", "new")
}

func TestBaselineSaveFailureAfterRename(t *testing.T) {
	dir := t.TempDir()
	s := openTestState(t, dir)
	if err := s.SetRawAndSave("_shadow_hash", "old"); err != nil {
		t.Fatal(err)
	}
	scan := s.BeginBaseline()
	scan.SetRaw("_shadow_hash", "new")
	write := stateFileWriter
	t.Cleanup(func() { stateFileWriter = write })
	stateFileWriter = func(path string, mode fs.FileMode, data []byte) error {
		stateFileWriter = write
		if err := write(path, mode, data); err != nil {
			return err
		}
		// Directory sync can fail after the replacement is visible.
		return fs.ErrPermission
	}
	if err := scan.CommitBaseline(nil); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("commit error = %v", err)
	}
	rawValue(t, s, "_shadow_hash", "old")
	rawValue(t, openTestState(t, dir), "_shadow_hash", "old")
}
