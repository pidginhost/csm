package alert

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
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

func TestWebhookSendersRequireAnAcceptedPost(t *testing.T) {
	for _, tc := range []struct {
		status    int
		location  string
		delivered bool
	}{
		{http.StatusFound, "/login", false},
		{http.StatusMovedPermanently, "/login", false},
		{http.StatusSeeOther, "/login", false},
		{http.StatusNotModified, "", false},
		// These keep the method and the body, so the target gets the finding.
		{http.StatusTemporaryRedirect, "/moved", true},
		{http.StatusPermanentRedirect, "/moved", true},
		{http.StatusNoContent, "", true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var visits []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				visits = append(visits, r.Method+" "+r.URL.Path+" "+strconv.FormatBool(strings.Contains(string(body), "fixture-body")))
				if r.URL.Path != "/hook" {
					return
				}
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			cfg := &config.Config{}
			cfg.Alerts.Webhook.URL = srv.URL + "/hook"
			for name, send := range map[string]func() error{
				"text": func() error { return SendWebhook(cfg, "s", "fixture-body") },
				"json": func() error { return SendWebhookJSON(cfg, map[string]any{"text": "fixture-body"}) },
			} {
				visits = nil
				err := send()
				if (err == nil) != tc.delivered {
					t.Errorf("%s: err = %v, want delivered=%v", name, err, tc.delivered)
				}
				want := []string{"POST /hook true"}
				if tc.location == "/moved" {
					want = append(want, "POST /moved true")
				}
				if !slices.Equal(visits, want) {
					t.Errorf("%s: visits = %q, want %q", name, visits, want)
				}
			}
		})
	}
}
