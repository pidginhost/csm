package reporting_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/reporting"
)

// notReported names every check that can block an address and is not
// reported, with the reason. A new blocking check must be mapped to a class
// or added here.
var notReported = map[string]string{
	"api_auth_failure":            "an expired token in a customer's own integration looks the same",
	"api_auth_failure_realtime":   "one failure is not an attack",
	"ftp_auth_failure_realtime":   "one failure is not an attack; ftp_bruteforce reports the threshold",
	"ssh_login_unknown_ip":        "a successful login, not an attack",
	"smtp_probe_abuse":            "connections without a login attempt fit no class",
	"email_cloud_relay_abuse":     "sends with a stolen login, not login guessing",
	"email_compromised_account":   "sends with a stolen login, not login guessing",
	"email_php_form_relay":        "its address comes from a mail header a local account can forge",
	"c2_connection":               "its address is a destination, not a client",
	"ip_reputation":               "its evidence is another list",
	"http_request_flood":          "a busy crawler or a shared office can look the same",
	"http_scanner_profile":        "a crawler that follows dead links can look the same",
	"http_claimed_bot_unverified": "a real crawler whose DNS check failed looks the same",
	"http_ua_spoof":               "a script or an unusual client is not an attack by itself",
	"wp_comment_flood":            "comment spam fits no class",
}

func TestEveryBlockingCheckIsReportedOrLeftOut(t *testing.T) {
	left := make(map[string]bool)
	for _, check := range checkpolicy.AllCheckNames() {
		_, reported := reporting.Classify(check)
		_, leftOut := notReported[check]
		blocks := checkpolicy.ResponsePolicyFor(check).Block != checkpolicy.BlockNever
		switch {
		case reported && leftOut:
			t.Errorf("%s is reported and listed as left out", check)
		case blocks && !reported && !leftOut:
			t.Errorf("%s blocks addresses and is neither reported nor listed as left out", check)
		case leftOut && !blocks:
			t.Errorf("%s is listed as left out but does not block", check)
		}
		left[check] = leftOut
	}
	for check := range notReported {
		if !left[check] {
			t.Errorf("%s is not a registered check", check)
		}
	}
}

// A minimum severity no producer reaches makes a check silently unreportable.
func TestReportedChecksHaveTheirMinimumSeverity(t *testing.T) {
	want := map[string]struct {
		class reporting.Class
		min   alert.Severity
	}{
		"admin_panel_bruteforce":   {reporting.ClassBruteforce, alert.Critical},
		"ftp_bruteforce":           {reporting.ClassBruteforce, alert.High},
		"mail_account_compromised": {reporting.ClassBruteforce, alert.Critical},
		"mail_bruteforce":          {reporting.ClassBruteforce, alert.Critical},
		"pam_bruteforce":           {reporting.ClassBruteforce, alert.Critical},
		"smtp_bruteforce":          {reporting.ClassBruteforce, alert.Critical},
		"stalwart_ban":             {reporting.ClassBruteforce, alert.Critical},
		"webmail_bruteforce":       {reporting.ClassBruteforce, alert.High},
		"wp_login_bruteforce":      {reporting.ClassBruteforce, alert.Critical},
		"xmlrpc_abuse":             {reporting.ClassBruteforce, alert.Critical},
		"credential_stuffing":      {reporting.ClassCredentialStuffing, alert.High},
		"bad_asn_outbound":         {reporting.ClassBadASNEgress, alert.High},
		"mail_spam_source":         {reporting.ClassSpam, alert.High},

		"modsec_block_escalation":     {reporting.ClassWebAttack, alert.Critical},
		"modsec_csm_block_escalation": {reporting.ClassWebAttack, alert.Critical},
		"waf_attack_blocked":          {reporting.ClassWebAttack, alert.High},
	}
	emitted := emittedSeverities(t, "../checks", "../daemon")
	for _, check := range checkpolicy.AllCheckNames() {
		class, reported := reporting.Classify(check)
		w, wanted := want[check]
		if reported != wanted || class != w.class {
			t.Errorf("%s: class %q, want %q", check, class, w.class)
		}
		if !reported || !wanted {
			continue
		}
		if !emitted[check][w.min] {
			t.Errorf("%s: no producer raises it at its minimum severity %v, only %v", check, w.min, emitted[check])
		}
		gate := reporting.Gate{Enabled: map[reporting.Class]bool{class: true}}
		if class == reporting.ClassSpam {
			gate.SharedSenders = func(net.IP) bool { return false }
		}
		for _, sev := range []alert.Severity{alert.Warning, alert.High, alert.Critical} {
			_, ok := gate.Consider(alert.Finding{Check: check, Severity: sev, SourceIP: "198.51.100.7", Timestamp: time.Unix(1_700_000_000, 0)})
			if ok != (sev >= w.min) {
				t.Errorf("%s at %v: reported %v", check, sev, ok)
			}
		}
	}
}

// emittedSeverities reads from the source of dirs which severities each check
// is raised with: a finding literal's own Severity, or every severity its
// function assigns to the variable the literal uses. A check named by a
// variable stands for every name the function assigns to it.
func emittedSeverities(t *testing.T, dirs ...string) map[string]map[alert.Severity]bool {
	t.Helper()
	levels := map[string]alert.Severity{"Warning": alert.Warning, "High": alert.High, "Critical": alert.Critical}
	level := func(e ast.Expr) (alert.Severity, bool) {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return 0, false
		}
		if pkg, isIdent := sel.X.(*ast.Ident); !isIdent || pkg.Name != "alert" {
			return 0, false
		}
		sev, ok := levels[sel.Sel.Name]
		return sev, ok
	}
	out := make(map[string]map[alert.Severity]bool)
	inFunc := func(fn *ast.FuncDecl) {
		assigned := make(map[string][]alert.Severity)
		named := make(map[string][]string)
		ast.Inspect(fn, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == len(as.Rhs) {
				for i, rhs := range as.Rhs {
					if id, ok := as.Lhs[i].(*ast.Ident); ok {
						if sev, ok := level(rhs); ok {
							assigned[id.Name] = append(assigned[id.Name], sev)
						} else if s, ok := rhs.(*ast.BasicLit); ok && s.Kind == token.STRING {
							name, _ := strconv.Unquote(s.Value)
							named[id.Name] = append(named[id.Name], name)
						}
					}
				}
			}
			return true
		})
		ast.Inspect(fn, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			var names []string
			var sevs []alert.Severity
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, _ := kv.Key.(*ast.Ident)
				switch {
				case key == nil:
				case key.Name == "Check":
					if s, ok := kv.Value.(*ast.BasicLit); ok {
						name, _ := strconv.Unquote(s.Value)
						names = []string{name}
					} else if id, ok := kv.Value.(*ast.Ident); ok {
						names = named[id.Name]
					}
				case key.Name == "Severity":
					if sev, ok := level(kv.Value); ok {
						sevs = []alert.Severity{sev}
					} else if id, ok := kv.Value.(*ast.Ident); ok {
						sevs = assigned[id.Name]
					}
				}
			}
			for _, check := range names {
				if out[check] == nil {
					out[check] = make(map[alert.Severity]bool)
				}
				for _, sev := range sevs {
					out[check][sev] = true
				}
			}
			return true
		})
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
					inFunc(fn)
				}
			}
		}
	}
	return out
}
