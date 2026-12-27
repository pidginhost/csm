package checks

import (
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

// WordPress's HTTP API names itself on every request, so another site
// reading this one's REST API is not an impostor.
func TestWordPressServerGETIsNotASpoof(t *testing.T) {
	scan := func(method string, scripting bool) int {
		var lines []string
		for i := range 30 {
			lines = append(lines, domlogTestLine("203.0.113.60", i, method, "/wp-json/wc/v3/products?page=2", 200, "WordPress/6.7; https://shop.example"))
		}
		cfg := &config.Config{}
		cfg.Thresholds.HTTPUAScriptingEnabled = scripting
		_, findings := scanDomlogFile(t, cfg, nopBotClassifier{}, lines)
		for _, f := range findings {
			if f.Check != "http_ua_spoof" {
				t.Errorf("unexpected finding %+v", f)
			}
		}
		return len(findings)
	}
	if n := scan("GET", false); n != 0 {
		t.Errorf("30 GETs by default: %d findings, want none", n)
	}
	if n := scan("GET", true); n != 1 {
		t.Errorf("30 GETs with the scripting opt-in: %d findings, want one", n)
	}
	// Pingbacks are POSTs and stay out of the opt-in.
	if n := scan("POST", true); n != 0 {
		t.Errorf("30 pingbacks with the scripting opt-in: %d findings, want none", n)
	}
	if kind := classifyUA("WordPress/6.7; https://shop.example Googlebot/2.1", "GET"); kind != uaKindClaimedBot {
		t.Errorf("a claimed crawler hid behind a WordPress agent: kind %v", kind)
	}
}
