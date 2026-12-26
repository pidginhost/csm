package alert

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func captureStderrText(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = previous }()
	fn()
	_ = w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestSendersKeepURLPathOutOfErrors(t *testing.T) {
	for _, url := range []string{
		"http://127.0.0.1:1/services/FIXTUREPATH?key=FIXTUREPATH", // refused
		"http://127.0.0.1:1/FIXTUREPATH\x7f",                      // does not parse
	} {
		cfg := &config.Config{Hostname: "h.example"}
		cfg.Alerts.Webhook.URL = url
		cfg.Alerts.Webhook.HMACSecret = "dummy"
		cfg.Alerts.Heartbeat.Enabled = true
		cfg.Alerts.Heartbeat.URL = url
		got := map[string]string{"heartbeat": captureStderrText(t, func() { SendHeartbeat(cfg) })}
		for name, err := range map[string]error{
			"text":    SendWebhook(cfg, "s", "b"),
			"json":    SendWebhookJSON(cfg, map[string]any{"text": "b"}),
			"phpanel": SendPhpanelWebhookFinding(cfg, Finding{Check: "webshell"}),
		} {
			if err == nil {
				t.Fatalf("%s: no error for %q", name, url)
			}
			got[name] = err.Error()
		}
		for name, text := range got {
			if strings.Contains(text, "FIXTUREPATH") {
				t.Errorf("%s error shows the URL path: %s", name, text)
			}
			if !strings.Contains(text, "connection refused") && !strings.Contains(text, "invalid control character") {
				t.Errorf("%s error lost its cause: %s", name, text)
			}
		}
	}
}
