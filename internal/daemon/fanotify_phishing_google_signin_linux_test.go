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

func TestCheckHTMLPhishingGoogleSignInButtonNoAlert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.html")
	body := `<!DOCTYPE html><html><head><title>Driving test practice</title></head><body>
<input type="email" placeholder="Email"><input type="password" placeholder="Password">
<div id="gbtn">Continue with Google</div>
<script>
const s=document.createElement('script');s.src='https://accounts.google.com/gsi/client';
async function login(){return fetch('api.php?a=login',{method:'POST'});}
</script>
<p>` + strings.Repeat("practice question ", 40) + `</p>
</body></html>`
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	fd := openRawFd(t, path)

	ch := make(chan alert.Finding, 10)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkHTMLPhishing(fd, "/home/a/public_html/index.html", "pi")
	select {
	case a := <-ch:
		if a.Check == "phishing_realtime" {
			t.Errorf("site login with Google sign-in raised %q: %s", a.Check, a.Message)
		}
	default:
	}
}
