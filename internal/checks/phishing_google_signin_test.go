package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A site's own login page that offers "Continue with Google" loads Google's
// sign-in library from accounts.google.com. That is not Google impersonation.
func googleSignInPage(extra string) string {
	return `<!DOCTYPE html><html><head><title>Driving test practice</title>
<style>body{font-family:sans-serif}</style></head><body>
<div id="auth">
<input id="lu" type="email" placeholder="Email">
<input id="lp" type="password" placeholder="Password">
<button id="go">Log in</button>
<div id="gbtn">Continue with Google</div>
</div>
<script>
function loadGoogle(){return new Promise(res=>{const s=document.createElement('script');s.src='https://accounts.google.com/gsi/client';s.async=true;s.onload=res;document.head.appendChild(s);});}
function oauthFallback(){return 'https://accounts.google.com/o/oauth2/v2/auth?client_id=x';}
async function login(){const r=await fetch('api.php?a=login',{method:'POST'});return r.json();}
` + extra + `
</script>
</body></html>`
}

func TestAnalyzeHTMLForPhishingGoogleSignInButtonNotFlagged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.html")
	if err := os.WriteFile(path, []byte(googleSignInPage("")), 0600); err != nil {
		t.Fatal(err)
	}
	if res := analyzeHTMLForPhishing(context.Background(), path); res != nil {
		t.Fatalf("site login with Google sign-in flagged as %s phishing: %v", res.brand, res.indicators)
	}
}

func TestAnalyzeHTMLForPhishingGoogleAccountsLinkStillCounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.html")
	page := googleSignInPage(`window.location.href='https://accounts.google.com/signin';`)
	if err := os.WriteFile(path, []byte(page), 0600); err != nil {
		t.Fatal(err)
	}
	res := analyzeHTMLForPhishing(context.Background(), path)
	if res == nil || res.brand != "Google" {
		t.Fatalf("page sending victims on to accounts.google.com must still name Google, got %+v", res)
	}
}

func TestBodyNamesBrand(t *testing.T) {
	cases := []struct {
		content, pattern string
		want             bool
	}{
		{"src='https://accounts.google.com/gsi/client'", "accounts.google", false},
		{"https://accounts.google.com/o/oauth2/v2/auth", "accounts.google", false},
		{"https://accounts.google.com/gsi/client https://accounts.google.com/signin", "accounts.google", true},
		{"https://accounts.google.com/servicelogin", "accounts.google", true},
		{"open google drive", "google drive", true},
		{"nothing here", "accounts.google", false},
	}
	for _, c := range cases {
		if got := BodyNamesBrand(strings.ToLower(c.content), c.pattern); got != c.want {
			t.Errorf("BodyNamesBrand(%q, %q) = %v, want %v", c.content, c.pattern, got, c.want)
		}
	}
}
