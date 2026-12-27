package challenge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// pageHarness runs the page's own script against the few browser objects it
// uses, prints what the visitor ends up with, and answers a shown CAPTCHA.
const pageHarness = `
const {page, mode} = JSON.parse(require("fs").readFileSync(0, "utf8"));
const attrs = tag => Object.fromEntries([...tag.matchAll(/([\w-]+)="([^"]*)"/g)].map(m => [m[1], m[2]]));
const result = {posts: [], scripts: []};
function element() {
  return {style: {}, children: [], appendChild(c) { this.children.push(c); }, setAttribute(k, v) { this[k] = v; },
    submit() { result.posts.push([this.action, Object.fromEntries(this.children.map(c => [c.name, c.value]))]); }};
}
const ids = {bar: element(), status: element()};
const markup = page.replace(/<noscript>.*?<\/noscript>/gs, "").match(/<form id="captcha"[^>]*>.*?<\/form>/s);
if (markup) {
  const form = attrs(markup[0].match(/<form[^>]*>/)[0]);
  const captcha = ids.captcha = element();
  Object.assign(captcha, {hidden: /<form[^>]* hidden[ >]/.test(markup[0]), action: form.action, elements: {},
    getAttribute: name => form[name]});
  for (const [tag] of markup[0].matchAll(/<input[^>]*>/g)) {
    const input = {value: "", ...attrs(tag)};
    captcha.children.push(input);
    captcha.elements[input.name] = input;
  }
  ids.widget = attrs(markup[0].match(/<div[^>]*data-sitekey[^>]*>/)[0]);
}
globalThis.window = globalThis;
window.location = {href: "http://shop.example.com/cart"};
globalThis.document = {getElementById: id => ids[id] || null, createElement: element,
  body: {appendChild(c) {
    if (!c.src) return;
    result.scripts.push(c.src);
    if (mode === "blocked") return c.onerror();
    window[ids.widget["data-callback"]]("widget-token");
  }}};
globalThis.requestAnimationFrame = f => setTimeout(f, 0);
const real = crypto.subtle;
Object.defineProperty(globalThis, "crypto", {value: {
  insecure: {}, blocked: {}, failing: {subtle: {digest: () => Promise.reject(new Error("refused"))}},
  exhausted: {subtle: {digest: () => exhausted}}, working: {subtle: real},
}[mode]});
const exhausted = Promise.resolve(new Uint8Array(32).fill(255).buffer);
if (mode === "exhausted") {
  // Every hash is wrong: a small batch and a small limit reach the end fast.
  globalThis.TextEncoder = class { encode() { return ""; } };
}
let script = page.match(/<script>\s*(\(function.*?)<\/script>/s)[1];
if (mode === "exhausted") script = script.replace("batchSize = 50000", "batchSize = 5").replace("10000000", "10");
(0, eval)(script);
process.on("exit", () => {
  result.status = ids.status.textContent || "";
  result.shown = !!ids.captcha && !ids.captcha.hidden;
  console.log(JSON.stringify(result));
});
`

type pageResult struct {
	Posts   [][2]any
	Scripts []string
	Status  string
	Shown   bool
}

func runPage(t *testing.T, page, mode string) pageResult {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CSM_REQUIRE_NODE") == "1" {
			t.Fatalf("CSM_REQUIRE_NODE=1 but node is unavailable: %v", err)
		}
		t.Skip("node is not installed; set CSM_REQUIRE_NODE=1 to require it")
	}
	input, err := json.Marshal(map[string]string{"page": page, "mode": mode})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), node, "-e", pageHarness)
	cmd.Stdin = strings.NewReader(string(input))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var result pageResult
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return result
}

func challengePage(t *testing.T, provider string) string {
	t.Helper()
	s, list := newServerForTest(t)
	if provider != "" {
		configureCaptcha(t, s, true)
		s.captcha.(*captchaProvider).name = provider
	}
	list.Add("192.0.2.7", "test", time.Hour)
	req := httptest.NewRequest(http.MethodGet, "/challenge", nil)
	req.RemoteAddr = "192.0.2.7:55000"
	rr := httptest.NewRecorder()
	s.handleChallenge(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	return rr.Body.String()
}

func TestPageOffersCaptchaWhenTheCheckCannotFinish(t *testing.T) {
	for provider, script := range map[string]string{
		"turnstile": "https://challenges.cloudflare.com/turnstile/v0/api.js",
		"hcaptcha":  "https://js.hcaptcha.com/1/api.js",
	} {
		page := challengePage(t, provider)
		// Without crypto.subtle, as on plain HTTP; refused by the browser; and
		// out of attempts.
		for _, mode := range []string{"insecure", "failing", "exhausted"} {
			t.Run(provider+"/"+mode, func(t *testing.T) {
				got := runPage(t, page, mode)
				if !got.Shown || len(got.Scripts) != 1 || got.Scripts[0] != script || len(got.Posts) != 1 {
					t.Fatalf("the visitor cannot use the CAPTCHA: %+v", got)
				}
				fields, _ := got.Posts[0][1].(map[string]any)
				if got.Posts[0][0] != "/challenge/captcha-verify" || fields["captcha-token"] != "widget-token" ||
					fields["dest"] != "http://shop.example.com/cart" || fields["nonce"] == "" || fields["token"] == "" {
					t.Errorf("submitted %+v", got.Posts)
				}
			})
		}
		t.Run(provider+"/working", func(t *testing.T) {
			got := runPage(t, page, "working")
			if got.Shown || len(got.Scripts) != 0 || len(got.Posts) != 1 || got.Posts[0][0] != "/challenge/verify" {
				t.Errorf("a browser that solves the check should not load the CAPTCHA: %+v", got)
			}
		})
	}
	if got := runPage(t, challengePage(t, "turnstile"), "blocked"); len(got.Posts) != 0 || !strings.Contains(got.Status, "could not be loaded") {
		t.Errorf("blocked CAPTCHA script = %+v", got)
	}
}

func TestPageSaysWhenTheCheckCannotFinishWithoutCaptcha(t *testing.T) {
	page := challengePage(t, "")
	for _, mode := range []string{"insecure", "failing", "exhausted"} {
		got := runPage(t, page, mode)
		if len(got.Posts) != 0 || len(got.Scripts) != 0 || !strings.Contains(got.Status, "Verification failed") {
			t.Errorf("%s = %+v", mode, got)
		}
	}
}

// Without JavaScript neither check can run, so nothing there may promise one.
func TestPageWithoutJavaScriptOffersNoWidget(t *testing.T) {
	page := challengePage(t, "turnstile")
	block := regexp.MustCompile(`(?s)<noscript>.*?</noscript>`).FindString(page)
	if !strings.Contains(block, "JavaScript is required") || strings.Contains(block, "form") {
		t.Errorf("noscript block = %q", block)
	}
}

// Each endpoint accepts only its own proof.
func TestNeitherCheckAcceptsTheProofOfTheOther(t *testing.T) {
	const ip = "192.0.2.7"
	for _, tc := range []struct {
		name, path string
		accepted   bool // what the CAPTCHA provider answers
		fields     []string
	}{
		{"solved puzzle at the CAPTCHA endpoint", "/challenge/captcha-verify", true, []string{"solution"}},
		{"refused CAPTCHA with a solved puzzle", "/challenge/captcha-verify", false, []string{"solution", "captcha-token"}},
		{"CAPTCHA token at the puzzle endpoint", "/challenge/verify", true, []string{"captcha-token"}},
		{"nothing at the CAPTCHA endpoint", "/challenge/captcha-verify", true, nil},
		{"nothing at the puzzle endpoint", "/challenge/verify", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, list := newServerForTest(t)
			s.cfg.Challenge.Difficulty = 2
			configureCaptcha(t, s, tc.accepted)
			list.Add(ip, "test", time.Hour)
			nonce := generateNonce()
			for verifyPoW(nonce, "", 2) || verifyPoW(nonce, "widget-token", 2) {
				nonce = generateNonce()
			}
			values := map[string]string{"captcha-token": "widget-token", "solution": solvePoW(nonce, 2)}
			form := "nonce=" + nonce + "&token=" + s.makeToken(ip, nonce)
			for _, field := range tc.fields {
				form += "&" + field + "=" + values[field]
			}
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.RemoteAddr = ip + ":55000"
			rr := httptest.NewRecorder()
			s.srv.Handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusForbidden || !list.Contains(ip) || rr.Header().Get("Set-Cookie") != "" {
				t.Errorf("status %d, still listed %v, cookie %q", rr.Code, list.Contains(ip), rr.Header().Get("Set-Cookie"))
			}
		})
	}
}

// A missing field is not a submitted proof, even when any solution would pass.
func TestChallengeRequiresSubmittedSolution(t *testing.T) {
	const ip = "192.0.2.7"
	s, list := newTestServer(t, baseCfg())
	list.Add(ip, "test", time.Hour)
	form := servedChallenge(t, s, ip)
	form.Del("solution")
	form.Set("captcha-token", "widget-response")
	if code := submitChallenge(s, ip, form); code != http.StatusForbidden || !list.Contains(ip) {
		t.Fatalf("missing solution returned %d, still listed %v", code, list.Contains(ip))
	}
	form.Set("solution", "0")
	if code := submitChallenge(s, ip, form); code != http.StatusOK || list.Contains(ip) {
		t.Fatalf("resubmission returned %d, still listed %v", code, list.Contains(ip))
	}
}

// The public integration redirects to the listener. Its page URL stops
// working the moment the verification succeeds.
func TestReturningVisitorOnPublicListener(t *testing.T) {
	const ip = "192.0.2.7"
	s, list := newServerForTest(t)
	cookie := mintVerifyCookie(t, s, ip)
	s.sessionSigner = nil
	list.Add(ip, "test", time.Hour)
	req := httptest.NewRequest(http.MethodGet, "https://challenge.example.com:8439/challenge?dest=https://shop.example.com/cart", nil)
	req.RemoteAddr = ip + ":55000"
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rr, req)
	body := rr.Body.String()
	if rr.Code != http.StatusOK || list.Contains(ip) || !strings.Contains(body, "Verified") ||
		strings.Contains(body, "refresh") || strings.Contains(body, "shop.example.com") {
		t.Errorf("status %d, still listed %v, want confirmation without redirect", rr.Code, list.Contains(ip))
	}
}

func TestChallengeCompletionOnPublicListener(t *testing.T) {
	const ip = "192.0.2.7"
	for _, endpoint := range []string{"/challenge/captcha-verify", "/challenge/verify"} {
		s, list := newTestServer(t, baseCfg())
		configureCaptcha(t, s, true)
		list.Add(ip, "test", time.Hour)
		form := servedChallenge(t, s, ip)
		if endpoint == "/challenge/captcha-verify" {
			form.Del("solution")
			form.Set("captcha-token", "widget-response")
		}
		const host = "https://challenge.example.com:8439"
		form.Set("dest", host+"/challenge?dest=https://shop.example.com/cart")
		req := httptest.NewRequest(http.MethodPost, host+endpoint, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = ip + ":55000"
		rr := httptest.NewRecorder()
		s.srv.Handler.ServeHTTP(rr, req)
		body := rr.Body.String()
		if rr.Code != http.StatusOK || list.Contains(ip) || !strings.Contains(body, "Verified") ||
			strings.Contains(body, "refresh") || strings.Contains(body, "shop.example.com") {
			t.Errorf("%s: status %d, still listed %v, want confirmation without redirect", endpoint, rr.Code, list.Contains(ip))
		}
	}
}
