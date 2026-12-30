package daemon

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/store"
)

const commentPayloadMsg = "CSM: Script payload in comment submission"

const commentPayloadBrowserMsg = "CSM: Script payload in comment submission from a browser"

func commentPayloadChainByID(t *testing.T, id int) string {
	t.Helper()
	rules, err := modsec.ParseRulesFile("configs/csm_modsec_custom.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if rule.ID == id {
			return ruleDirectives(rule.Raw)
		}
	}
	t.Fatalf("rule %d missing from the shipped rules", id)
	return ""
}

// ruleDirectives drops comment and blank lines. The parser keeps the lines
// that follow a rule with it, which are the next rule's comment.
func ruleDirectives(raw string) string {
	var kept []string
	for _, line := range strings.Split(raw, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

func commentPayloadChain(t *testing.T) string { return commentPayloadChainByID(t, 9900135) }

// browserMarkerChecks are the chained conditions that keep 9900135 to
// requests carrying neither browser header, as 9900133 does.
const browserMarkerChecks = "\nSecRule &REQUEST_HEADERS:Origin \"@eq 0\" \"t:none,chain\"\nSecRule &REQUEST_HEADERS:Sec-Fetch-Site \"@eq 0\" \"t:none,chain\"\n"

// commentPayloadRule compiles both @rx operands of the 9900135 chain with Go
// regexp, which also proves they stay RE2-compatible.
func commentPayloadRule(t *testing.T) (pathRE, argsRE *regexp.Regexp) {
	t.Helper()
	chain := commentPayloadChain(t)
	if n := strings.Count(chain, "\nSecRule "); n != 4 || !strings.Contains(chain, browserMarkerChecks) {
		t.Fatalf("got %d chained rules, want the two browser header checks, then a path check and a field check", n)
	}
	operand := regexp.MustCompile(`(?m)^SecRule (REQUEST_FILENAME|ARGS) "@rx ([^"]+)" "([^"]+)"$`)
	rules := operand.FindAllStringSubmatch(chain, -1)
	if len(rules) != 2 || rules[0][1] != "REQUEST_FILENAME" || rules[0][3] != "t:none,t:urlDecodeUni,chain" ||
		rules[1][1] != "ARGS" || rules[1][3] != "t:none,t:lowercase" {
		t.Fatal("9900135 must check the decoded path, dot segments unresolved, then the lowercased fields")
	}
	return regexp.MustCompile(rules[0][2]), regexp.MustCompile(rules[1][2])
}

func TestCommentPayloadRuleShape(t *testing.T) {
	conf := string(embeddedModSec)
	if n := strings.Count(conf, "id:9900135,"); n != 1 {
		t.Fatalf("rule 9900135 defined %d times, want 1", n)
	}
	head := commentPayloadChain(t)
	if strings.Contains(strings.ToLower(head), "logdata:") {
		t.Fatal("9900135 must keep submitted fields out of logdata")
	}
	// LiteSpeed's engine is proven only with hex escapes and $; an escape it
	// cannot parse silently disables the rule there.
	for _, esc := range []string{`\z`, `\t`, `\n`, `\f`, `\r`, `\s`} {
		if strings.Contains(head, esc) {
			t.Fatalf("9900135 uses %s; spell it as a hex escape or $", esc)
		}
	}
	if !strings.HasPrefix(head, `SecRule REQUEST_METHOD "@streq POST"`) {
		t.Fatalf("9900135 must start by matching POST only: %.80q", head)
	}
	if !strings.Contains(head, "id:9900135,phase:2,deny,status:403,log,t:none") {
		t.Fatal("9900135 must deny in phase 2 and log")
	}
	if !strings.Contains(head, "msg:'"+commentPayloadMsg+"'") {
		t.Fatalf("9900135 message must be %q", commentPayloadMsg)
	}
	if modsecSingleHitRules[9900135] {
		t.Fatal("9900135 must escalate on the normal hit count, not the first deny")
	}
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	excluded, err := db.GetModSecNoEscalateRules()
	if err != nil {
		t.Fatal(err)
	}
	if excluded[9900135] {
		t.Fatal("9900135 must not be excluded from escalation by default")
	}
}

// A third-party page can make a visitor's browser submit a payload, so
// browser-marked submissions get their own rule, denied with the same
// patterns but excluded from firewall escalation by default.
func TestCommentPayloadBrowserRuleSharesPatterns(t *testing.T) {
	head := commentPayloadChain(t)
	browser := commentPayloadChainByID(t, 9900136)
	if strings.Count(string(embeddedModSec), "id:9900136,") != 1 {
		t.Fatal("rule 9900136 must be defined once")
	}
	if !strings.HasPrefix(browser, `SecRule REQUEST_METHOD "@streq POST"`) ||
		!strings.Contains(browser, "id:9900136,phase:2,deny,status:403,log,t:none") ||
		!strings.Contains(browser, "msg:'"+commentPayloadBrowserMsg+"'") {
		t.Fatalf("9900136 must deny POST in phase 2 with its own message: %.160q", browser)
	}
	if !strings.Contains(browser, `SecRule REQUEST_HEADERS:Origin|REQUEST_HEADERS:Sec-Fetch-Site "@rx ^" "t:none,chain"`) || strings.Count(browser, "\nSecRule ") != 3 {
		t.Fatal("9900136 must require either browser header before checking the path and fields")
	}
	tail := func(chain string) string {
		_, after, found := strings.Cut(chain, "\nSecRule REQUEST_FILENAME ")
		if !found {
			t.Fatal("comment payload rule has no path check")
		}
		return after
	}
	if tail(head) != tail(browser) {
		t.Fatal("9900135 and 9900136 must use the same path and field checks")
	}
	if modsecSingleHitRules[9900136] {
		t.Fatal("9900136 must not ban on the first deny")
	}
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	excluded, err := db.GetModSecNoEscalateRules()
	if err != nil {
		t.Fatal(err)
	}
	if !excluded[9900136] {
		t.Fatal("9900136 must be excluded from escalation by default")
	}
}

// Browser-marked comment payload denies never ban on a default store, while
// an operator can turn their escalation back on.
func TestParseModSec_BrowserCommentPayloadDoesNotBanByDefault(t *testing.T) {
	for _, server := range []string{"apache", "litespeed"} {
		t.Run(server, func(t *testing.T) {
			resetModSecState()
			t.Cleanup(resetModSecState)
			sdb, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			prev := store.Global()
			store.SetGlobal(sdb)
			t.Cleanup(func() {
				store.SetGlobal(prev)
				_ = sdb.Close()
			})
			installModSecRegistryForTest(t, map[int]string{9900136: "deny"})
			cfg := &config.Config{}
			cfg.Thresholds.ModSecEscalationHits = 3
			cfg.Thresholds.ModSecEscalationWindowMin = 10
			line := modsecApacheLine("203.0.113.73", "9900136", commentPayloadBrowserMsg, "")
			if server == "litespeed" {
				line = strings.Replace(liteSpeedTriggerLine210710, `"210710"`, `"9900136"`, 1)
			}
			for hit := 1; hit <= 10; hit++ {
				findings := parseModSecLogLineDeduped(line, cfg)
				if hit == 1 {
					if len(findings) != 1 || findings[0].Check != "modsec_block_realtime" {
						t.Fatalf("first deny findings = %+v, want one HTTP block", findings)
					}
				} else if len(findings) != 0 {
					t.Fatalf("excluded deny %d emitted findings: %+v", hit, findings)
				}
			}
			if err := sdb.RemoveModSecNoEscalateRule(9900136); err != nil {
				t.Fatal(err)
			}
			for hit := 1; hit <= cfg.Thresholds.ModSecEscalationHits; hit++ {
				findings := parseModSecLogLineDeduped(line, cfg)
				if hit < cfg.Thresholds.ModSecEscalationHits {
					if len(findings) != 0 {
						t.Fatalf("excluded history or first deny caused a ban: %+v", findings)
					}
				} else if len(findings) != 1 || findings[0].Check != "modsec_csm_block_escalation" {
					t.Fatalf("operator-enabled escalation findings = %+v", findings)
				}
			}
		})
	}
}

func TestCommentPayloadMatchSpansAreBounded(t *testing.T) {
	_, args := commentPayloadRule(t)
	expr, err := syntax.Parse(args.String(), syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	var check func(*syntax.Regexp)
	check = func(node *syntax.Regexp) {
		switch node.Op {
		case syntax.OpPlus, syntax.OpStar:
			t.Fatalf("unbounded repetition in field operand: %s", node)
		case syntax.OpRepeat:
			if node.Max < 0 || node.Max > 256 {
				t.Fatalf("field operand exceeds the match span: %s", node)
			}
		}
		for _, sub := range node.Sub {
			check(sub)
		}
	}
	check(expr)
}

func TestCommentPayloadPathPattern(t *testing.T) {
	pathRE, _ := commentPayloadRule(t)
	for _, p := range []string{"/wp-comments-post.php", "/blog/wp-comments-post.php", "/wp-comments-post.php/x"} {
		if !pathRE.MatchString(p) {
			t.Errorf("path %q must match", p)
		}
	}
	for _, p := range []string{"/my-wp-comments-post.php", "/wp-comments-post.php.bak", "/wp-comments-post.phpx", "/wp-login.php"} {
		if pathRE.MatchString(p) {
			t.Errorf("path %q must not match", p)
		}
	}
}

func TestCommentPayloadArgsPattern(t *testing.T) {
	_, argsRE := commentPayloadRule(t)
	// ModSecurity lowercases ASCII bytes, including in otherwise UTF-8 input.
	matches := func(value string) bool {
		b := []byte(value)
		for i, c := range b {
			if 'A' <= c && c <= 'Z' {
				b[i] = c + ('a' - 'A')
			}
		}
		return argsRE.Match(b)
	}
	for _, s := range []string{
		`<SCRIPT>alert(1)</script>`,
		`nice<script src=https://example.com/x.js></script>`,
		`x" autofocus onfocus=alert(1) y="`,
		`x' onmouseover='alert(1)`,
		`x"/onfocus=alert(1)//`,
		`great product"onfocus=alert(1) autofocus x="`,
		`<img src=x onerror=alert(1)>`,
		`<svg/onload=alert(1)>`,
		`<a href="javascript:alert(1)">x</a>`,
		`<a href = ' javascript:alert(1)'>x</a>`,
		`<button formaction=javascript:alert(1)>x</button>`,
		` autofocus tabindex=0 required onfocus=label`,
		`autofocus onfocus=alert(1)`,
		` onfocus=rating/scale tabindex=0 autofocus`,
		` onfocus="label" autofocus`,
		`onfocus=label autofocus`,
		` /onfocus=label autofocus`,
		` onfocus=label autofocus=""`,
		`x" title=y onmouseover=alert(1) x="`,
		`x" title = label onfocus=label`,
		`x" zz onmouseover=alert(1) x="`,
		`x" style=animation-name:spin onanimationstart=alert(1) x="`,
		`<img alt=">" src=x onerror=alert(1)>`,
		"<img src=x\n onerror\n=alert(1)>",
		`<iframe srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"></iframe>`,
		"<iframe\nsrcdoc = '&lt;script&gt;alert(1)&lt;/script&gt;'>",
		`<object data="javascript:alert(1)"></object>`,
		`<object data = ' javascript:alert(1)'>`,
		"<object DATA = '\x1fJaVaScRiPt:'>",
		"<object data=\t\x01javascript:>",
		`<iframe/SRCDOC='plain text'>`,
	} {
		if !matches(s) {
			t.Errorf("payload %q must match", s)
		}
	}
	for _, s := range []string{
		`Don't buy it. It's "great" until it breaks, and the seller's reply was 'meh'.`,
		`The onfocus event fires when the field gets focus; autofocus sets it on load.`,
		`Type javascript: in the address bar to see what happens.`,
		`https://example.com/product/?ref=online&utm=1`,
		`<blockquote cite="https://example.com/">quoted</blockquote> and <code>x = y</code>`,
		`She said "only=1" and "one = two".`,
		`<a href="https://example.com/" title="once">link</a>`,
		`5 < 6 and online = always`,
		`The camera manual is at https://example.com/oncall=team/autofocus`,
		`Set online=yes autofocusable in the preferences.`,
		`Set mode=compact online=yes in the preferences.`,
		`Use online = always; the manual is at https://example.com/docs/autofocus now.`,
		`The manual is at https://example.com/docs/autofocus and says set online=yes.`,
		`O'Neil wrote: one=1`,
		`<strong>On sale</strong> <em>onto</em>`,
		`The XML uses <scripture> and <script-name> elements.`,
		`The example link is https://example.com/?transaction=javascript:book`,
		"<span\vonclick=label>text</span>",
		"The XML element is <SCR\u0130PT>.",
		`The iframe srcdoc attribute takes inline HTML instead of a URL.`,
		`The export is at https://example.com/?data=javascript:book`,
		`Our metadata=javascript: setting is off.`,
		"<object data=\v'javascript:'>",
		"<object data=\x1f javascript:>",
		`<object data="https://example.com/"></object>`,
		`<iframe data-srcdoc="plain text"></iframe>`,
	} {
		if matches(s) {
			t.Errorf("ordinary comment %q must not match", s)
		}
	}
}

// Comment payload denies follow the normal hit count: the third deny within
// the window bans, a lone deny or two never do.
func TestParseModSec_CommentPayloadEscalatesOnThirdDeny(t *testing.T) {
	for _, server := range []string{"apache", "litespeed"} {
		t.Run(server, func(t *testing.T) {
			resetModSecState()
			t.Cleanup(resetModSecState)
			sdb, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			prev := store.Global()
			store.SetGlobal(sdb)
			t.Cleanup(func() {
				store.SetGlobal(prev)
				_ = sdb.Close()
			})
			installModSecRegistryForTest(t, map[int]string{9900135: "deny"})
			cfg := &config.Config{}
			cfg.Thresholds.ModSecEscalationHits = 3
			cfg.Thresholds.ModSecEscalationWindowMin = 10
			line := modsecApacheLine("203.0.113.71", "9900135", commentPayloadMsg, "")
			if server == "litespeed" {
				line = strings.Replace(liteSpeedTriggerLine210710, `"210710"`, `"9900135"`, 1)
			}
			for hit := 1; hit <= 3; hit++ {
				findings := parseModSecLogLineDeduped(line, cfg)
				switch hit {
				case 1:
					if len(findings) != 1 || findings[0].Check != "modsec_block_realtime" || findings[0].Severity != alert.High {
						t.Fatalf("first deny findings = %+v, want one High HTTP block", findings)
					}
				case 2:
					if len(findings) != 0 {
						t.Fatalf("second deny emitted findings: %+v", findings)
					}
				case 3:
					if len(findings) != 1 || findings[0].Check != "modsec_csm_block_escalation" {
						t.Fatalf("third deny findings = %+v, want one escalation", findings)
					}
				}
			}
			resetModSecState()
			for hit := 1; hit <= 2; hit++ {
				for _, f := range parseModSecLogLineDeduped(line, cfg) {
					if f.Check == "modsec_csm_block_escalation" {
						t.Fatalf("deny %d after reset banned: %+v", hit, f)
					}
				}
			}
		})
	}
}

// On LiteSpeed each denied comment logs a native line and an Apache-style
// twin; the pair is one hit, attributed to the site and its account.
func TestLiteSpeedCommentPayloadPairCountsOnce(t *testing.T) {
	resetModSecState()
	t.Cleanup(resetModSecState)
	t.Cleanup(checks.SetAccountOwnerLookupForTest(func(domain string) (string, bool) {
		if domain == "example.com" {
			return "exampleuser", true
		}
		return "", false
	}))
	installModSecRegistryForTest(t, map[int]string{9900135: "deny"})
	w, path, ch := observingWatcher(t, checkpolicy.ProducerModSecLog)
	w.handler = parseModSecLogLineDeduped
	const ip = "203.0.113.72"
	withGlobalStore(t, func(db *store.DB) {
		for pair := 1; pair <= 3; pair++ {
			native := strings.Replace(nativeMatch(pair, fmt.Sprintf("%s:5108%d", ip, pair)), `"9900008"`, `"9900135"`, 1)
			apache := strings.Replace(apacheMatch(pair, ip, "Access denied with code 403"), `"9900008"`, `"9900135"`, 1)
			appendLog(t, path, native+"\n")
			w.readNewLines()
			appendLog(t, path, apache+"\n")
			w.readNewLines()
			got := drainObservedFindings(ch)
			want := map[int]string{1: "modsec_block_realtime", 3: "modsec_csm_block_escalation"}[pair]
			if want == "" {
				if len(got) != 0 {
					t.Fatalf("pair %d: unexpected findings %+v", pair, got)
				}
			} else if len(got) != 1 || got[0].Check != want || got[0].Domain != "example.com" ||
				got[0].TenantID != "exampleuser" || got[0].SourceIP != ip {
				t.Fatalf("pair %d: want one %s for example.com/exampleuser, got %+v", pair, want, got)
			}
			if pair == 1 && got[0].Severity != alert.High {
				t.Fatalf("first deny severity = %v, want High", got[0].Severity)
			}
			if hits := db.GetModSecRuleHits()[9900135].Hits; hits != pair {
				t.Fatalf("after pair %d: rule hits = %d, want %d", pair, hits, pair)
			}
		}
	})
}
