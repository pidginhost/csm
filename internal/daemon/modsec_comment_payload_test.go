package daemon

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/store"
)

const commentPayloadMsg = "CSM: Script payload in comment submission"

func commentPayloadChain(t *testing.T) string {
	t.Helper()
	rules, err := modsec.ParseRulesFile("configs/csm_modsec_custom.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if rule.ID == 900135 {
			return rule.Raw
		}
	}
	t.Fatal("rule 900135 missing from the shipped rules")
	return ""
}

// Read the live operands so the corpus also checks RE2 compilation.
func commentPayloadRule(t *testing.T) (pathRE, candidateRE, argsRE *regexp.Regexp) {
	t.Helper()
	operand := regexp.MustCompile(`(?m)^SecRule (REQUEST_FILENAME|ARGS) "@rx ([^"]+)" "([^"]+)"`)
	rules := operand.FindAllStringSubmatch(commentPayloadChain(t), -1)
	want := []struct{ target, actions string }{
		{"REQUEST_FILENAME", "t:none,t:urlDecodeUni,t:normalizePath,chain"},
		{"ARGS", "t:none,t:lowercase,chain"},
		{"ARGS", "t:none,t:lowercase"},
	}
	if len(rules) != len(want) {
		t.Fatalf("got %d regex operands, want %d", len(rules), len(want))
	}
	var compiled [3]*regexp.Regexp
	for i, m := range rules {
		if m[1] != want[i].target || m[3] != want[i].actions {
			t.Fatalf("operand %d has target %q and actions %q", i, m[1], m[3])
		}
		re, err := regexp.Compile(m[2])
		if err != nil {
			t.Fatalf("%s operand does not compile in Go: %v", m[1], err)
		}
		compiled[i] = re
	}
	return compiled[0], compiled[1], compiled[2]
}

func TestCommentPayloadRuleShape(t *testing.T) {
	conf := string(embeddedModSec)
	if n := strings.Count(conf, "id:900135,"); n != 1 {
		t.Fatalf("rule 900135 defined %d times, want 1", n)
	}
	head := commentPayloadChain(t)
	if strings.Contains(strings.ToLower(head), "logdata:") {
		t.Fatal("900135 must keep submitted fields out of logdata")
	}
	// LiteSpeed's engine is proven only with hex escapes and $; an escape it
	// cannot parse silently disables the rule there.
	for _, esc := range []string{`\z`, `\t`, `\n`, `\f`, `\r`, `\s`} {
		if strings.Contains(head, esc) {
			t.Fatalf("900135 uses %s; spell it as a hex escape or $", esc)
		}
	}
	if !strings.HasPrefix(head, `SecRule REQUEST_METHOD "@streq POST"`) {
		t.Fatalf("900135 must start by matching POST only: %.80q", head)
	}
	if !strings.Contains(head, "id:900135,phase:2,deny,status:403,log,t:none") {
		t.Fatal("900135 must deny in phase 2 and log")
	}
	if !strings.Contains(head, "msg:'"+commentPayloadMsg+"'") {
		t.Fatalf("900135 message must be %q", commentPayloadMsg)
	}
	if modsecSingleHitRules[900135] {
		t.Fatal("900135 must escalate on the normal hit count, not the first deny")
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
	if excluded[900135] {
		t.Fatal("900135 must not be excluded from escalation by default")
	}
}

func TestCommentPayloadPathPattern(t *testing.T) {
	pathRE, _, _ := commentPayloadRule(t)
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
	_, candidateRE, argsRE := commentPayloadRule(t)
	// ModSecurity lowercases ASCII bytes, including in otherwise UTF-8 input.
	matches := func(value string) bool {
		b := []byte(value)
		for i, c := range b {
			if 'A' <= c && c <= 'Z' {
				b[i] = c + ('a' - 'A')
			}
		}
		return candidateRE.Match(b) && argsRE.Match(b)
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
		` onfocus=rating/scale tabindex=0 autofocus`,
		` onfocus="label" autofocus`,
		`x" title=y onmouseover=alert(1) x="`,
		`x" title = label onfocus=label`,
		`x" style=animation-name:spin onanimationstart=alert(1) x="`,
		`<img alt=">" src=x onerror=alert(1)>`,
		"<img src=x\n onerror\n=alert(1)>",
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
		`I'm setting online = yes in the preferences.`,
		`The guide says "set online = yes" here.`,
		`The camera manual is at https://example.com/oncall=team/autofocus`,
		`Set online=yes autofocusable in the preferences.`,
		`Set mode=compact online=yes in the preferences.`,
		`O'Neil wrote: one=1`,
		`<strong>On sale</strong> <em>onto</em>`,
		`The XML uses <scripture> and <script-name> elements.`,
		`The example link is https://example.com/?transaction=javascript:book`,
		"<span\vonclick=label>text</span>",
		"The XML element is <SCR\u0130PT>.",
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
			installModSecRegistryForTest(t, map[int]string{900135: "deny"})
			cfg := &config.Config{}
			cfg.Thresholds.ModSecEscalationHits = 3
			cfg.Thresholds.ModSecEscalationWindowMin = 10
			line := modsecApacheLine("203.0.113.71", "900135", commentPayloadMsg, "")
			if server == "litespeed" {
				line = strings.Replace(liteSpeedTriggerLine210710, `"210710"`, `"900135"`, 1)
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
	installModSecRegistryForTest(t, map[int]string{900135: "deny"})
	w, path, ch := observingWatcher(t, checks.ProducerModSecLog)
	w.handler = parseModSecLogLineDeduped
	const ip = "203.0.113.72"
	withGlobalStore(t, func(db *store.DB) {
		for pair := 1; pair <= 3; pair++ {
			native := strings.Replace(nativeMatch(pair, fmt.Sprintf("%s:5108%d", ip, pair)), `"900008"`, `"900135"`, 1)
			apache := strings.Replace(apacheMatch(pair, ip, "Access denied with code 403"), `"900008"`, `"900135"`, 1)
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
			if hits := db.GetModSecRuleHits()[900135].Hits; hits != pair {
				t.Fatalf("after pair %d: rule hits = %d, want %d", pair, hits, pair)
			}
		}
	})
}
