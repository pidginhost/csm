//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestCheckHTMLPhishingGoogleSignIn(t *testing.T) {
	useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, ".php", ".html"))
	body := `<!DOCTYPE html><html><head><title>Driving test practice</title></head><body>
<input type="email" placeholder="Email"><input type="password" placeholder="Password">
<div id="gbtn">Continue with Google</div>
<script>
const s=document.createElement('script');s.src='https://accounts.google.com/gsi/client';
async function login(){return fetch('api.php?a=login',{method:'POST'});}
</script>
<p>` + strings.Repeat("practice question ", 40) + `</p>
</body></html>`
	for _, tc := range []struct {
		title, label, check, brand string
	}{
		{"Driving test practice", "Continue with Google", "", ""},
		{"Google Workspace", "Continue with Google", "phishing_realtime", "Google"},
		{"Sign in - Google Accounts", "Continue with Google", "phishing_realtime", "Google"},
		{"Driving test practice", "Secured by Google", "phishing_realtime", "Google"},
		{"Driving test practice", "Google Docs", "phishing_realtime", "Google"},
		{"Driving test practice", "Dropbox", "phishing_realtime", "Dropbox"},
		{"Driving test practice", "EVIL_MARKER_A", "signature_match_realtime", ""},
	} {
		t.Run(tc.title+"/"+tc.label, func(t *testing.T) {
			page := strings.NewReplacer("Driving test practice", tc.title, "Continue with Google", tc.label).Replace(body)
			path := filepath.Join(t.TempDir(), "index.html")
			if err := os.WriteFile(path, []byte(page), 0600); err != nil {
				t.Fatal(err)
			}
			ch := make(chan alert.Finding, 10)
			fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
			fm.checkHTMLPhishing(openRawFd(t, path), "/home/a/public_html/index.html", "pi")
			close(ch)
			count := 0
			for got := range ch {
				count++
				if got.Check != tc.check || (tc.brand != "" && !strings.Contains(got.Message, tc.brand+" impersonation")) {
					t.Errorf("unexpected finding: %+v", got)
				}
			}
			if tc.check != "" && count != 1 {
				t.Errorf("got %d findings, want one %s", count, tc.check)
			}
		})
	}
}
