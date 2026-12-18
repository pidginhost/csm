package webui

import (
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestSettingsInfraCatchAll(t *testing.T) {
	const body = "hostname: test.example.com\ninfra_ips: ['::/0']\nfirewall:\n  infra_ips: ['0.0.0.0/0']\n"
	s, path := newSettingsTestServer(t, rand.Text(), body)
	w := postSettingsChange(t, s, "infra_ips", `{"":["::ffff:192.0.2.1/96"]}`)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(settingsFieldErrors(t, w)["infra_ips"], "every IPv4 address") {
		t.Fatalf("catch-all save returned %d without the expected field error", w.Code)
	}
	cfg, err := config.Load(path)
	if err != nil || len(cfg.InfraIPs) != 1 || cfg.InfraIPs[0] != "::/0" {
		t.Fatalf("original config no longer loads unchanged: %v", err)
	}
	w = postSettingsChange(t, s, "infra_ips", `{"":["192.0.2.1"]}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "every IPv4 address") {
		t.Fatalf("repair with a nested catch-all returned %d without the expected warning", w.Code)
	}
}
