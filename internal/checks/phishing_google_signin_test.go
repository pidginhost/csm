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
		{"https://example.test/accounts.google.com/gsi/client", "accounts.google", true},
		{"https://other-accounts.google.com/o/oauth2/auth", "accounts.google", true},
		{"https://example.test/?next=https://accounts.google.com/gsi/client", "accounts.google", true},
		{`href="https://example.test/?link='https://accounts.google.com/gsi/client'"`, "accounts.google", true},
		{"https://accounts.google.com:8443/gsi/client", "accounts.google", true},
		{"http://accounts.google.com/gsi/client", "accounts.google", true},
		{"https://accounts.google.com/GSI/client", "accounts.google", true},
		{"https://accounts.google.com/gsi/%2e%2e/signin", "accounts.google", true},
		{`src="https://accounts.google.com/gsi/a b/../../signin"`, "accounts.google", true},
		{"src='https://accounts.google.com/gsi/\t../signin'", "accounts.google", true},
		{"https://accounts.google.com/gsi//../../signin", "accounts.google", true},
		{"https://accounts.google.com/gsi/a%2fb/../../signin", "accounts.google", true},
		{"https://accounts.google.com/gsi/../signin", "accounts.google", true},
		{`src="https://accounts.google.com/gsi%2fclient with spaces"`, "accounts.google", true},
		{"https://accounts.google.com/gsi", "accounts.google", true},
		{"https://accounts.google.com/o/oauth2x/auth", "accounts.google", true},
		{"<script src=//ACCOUNTS.GOOGLE.COM/gsi/client>", "accounts.google", false},
		{"HTTPS://ACCOUNTS.GOOGLE.COM:443/o/oauth2/v2/auth", "accounts.google", false},
		{"<img src=https://accounts.google.com/gsi/dropbox>", "dropbox", true},
		{"https://accounts.google.com/gsi/client?next=accounts.google", "accounts.google", true},
		{"nothing here", "accounts.google", false},
	}
	for _, c := range cases {
		if got := strings.Contains(PhishingBrandText(c.content), c.pattern); got != c.want {
			t.Errorf("brand text for %q contains %q = %v, want %v", c.content, c.pattern, got, c.want)
		}
	}
}

func TestPhishingGoogleSignInIndependentEvidence(t *testing.T) {
	for _, tc := range []struct{ original, replacement, brand string }{
		{"Driving test practice", "Google Sign In", "Google"},
		{"Driving test practice", "Sign in - Google Accounts", "Google"},
		{"Continue with Google", "Secured by Google", "Google"},
		{"Continue with Google", "Dropbox", "Dropbox"},
		{"/gsi/client", "/GSI/client", "Google"},
	} {
		t.Run(tc.replacement, func(t *testing.T) {
			page := strings.Replace(googleSignInPage(""), tc.original, tc.replacement, 1)
			path := filepath.Join(t.TempDir(), "index.html")
			if err := os.WriteFile(path, []byte(page), 0600); err != nil {
				t.Fatal(err)
			}
			if got := analyzeHTMLForPhishing(context.Background(), path); got == nil || got.brand != tc.brand {
				t.Fatalf("got %+v, want %s phishing", got, tc.brand)
			}
		})
	}
}

func TestPhishingGoogleSignInVisibleEndpoint(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://accounts.google.com/gsi/style", false},
		{"https://accounts.google.com/o/oauth2/auth", false},
		{"https://accounts.google.com/GSI/style", true},
		{"https://accounts.google.com/signin", true},
	} {
		t.Run(tc.url, func(t *testing.T) {
			body := `<input type="password"><img src="` + tc.url + `">`
			path := filepath.Join(t.TempDir(), "index.html")
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if got := quickPhishingCheck(context.Background(), path); got != tc.want {
				t.Errorf("directory brand evidence = %v, want %v", got, tc.want)
			}
			got := analyzePHPPhishingContent(`<?php $value = $_POST['password']; ?>` + body)
			if (got != nil) != tc.want || (got != nil && got.brand != "Google") {
				t.Errorf("PHP result = %+v, want Google finding = %v", got, tc.want)
			}
		})
	}
}
