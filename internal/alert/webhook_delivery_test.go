package alert

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestWebhookRedirectDoesNotExposeURL(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/done" {
				if r.Referer() != "" {
					t.Error("redirect forwarded the webhook URL")
				}
				return
			}
			location := "/done"
			if malformed {
				location = r.URL.Path + "%zz"
			}
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		cfg := &config.Config{}
		cfg.Alerts.Webhook.URL = srv.URL + "/fixture-path"
		cfg.Alerts.Heartbeat.URL = cfg.Alerts.Webhook.URL
		cfg.Alerts.Heartbeat.Enabled = true
		err := SendWebhook(cfg, "subject", "body")
		if (err != nil) != malformed {
			t.Error("wrong delivery result")
		}
		log := captureStderrText(t, func() { SendHeartbeat(cfg) })
		srv.Close()
		if strings.Contains(fmt.Sprint(err)+log, "fixture-path") {
			t.Error("redirect error leaked the configured path")
		}
	}
}

func TestChatDeliveryTracksOnlyIncludedFindings(t *testing.T) {
	for _, kind := range []string{"slack", "discord"} {
		t.Run(kind, func(t *testing.T) {
			var hooks webhookBodies
			cfg := repeatGateConfig(t, hooks.server(t).URL)
			cfg.Alerts.Email.Enabled = false
			cfg.Alerts.Webhook.Type = kind
			size, char := slackTextLimit/4, "&"
			if kind == "discord" {
				size, char = discordFileLimit, "x"
			}
			findings := []Finding{
				{Check: "webshell", Message: "first finding", Severity: Critical},
				{Check: "webshell", Message: "large finding", Details: strings.Repeat(char, size), Severity: Critical},
				{Check: "webshell", Message: "last finding", Severity: Critical},
			}
			gate := newMapGate()
			err := DispatchWithNotificationFilter(cfg, findings, nil, nil, findings, nil, gate)
			bodies := hooks.snapshot()
			if len(bodies) != 1 || !strings.Contains(bodies[0], "first finding") || strings.Contains(bodies[0], "last finding") {
				t.Fatal("expected a single truncated message")
			}
			if gate.marked(findings[1]) {
				t.Error("partially sent finding recorded as delivered")
			}
			if !gate.marked(findings[0]) {
				t.Fatal("missing delivery of first finding")
			}
			if gate.marked(findings[2]) {
				t.Error("omitted finding recorded as delivered")
			}
			if err == nil {
				t.Error("omitted findings were not reported")
			}
		})
	}
}

func TestChatTitleCannotBreakMessageLimit(t *testing.T) {
	for _, title := range []string{strings.Repeat("x", discordContentLimit), "title ```"} {
		text, cut := codeBlock(title, "finding", "cut", discordContentLimit)
		if len(text) > discordContentLimit || cut || !strings.Contains(text, "finding") || strings.Count(text, "```") != 2 {
			t.Errorf("title displaced a short finding or broke its code block (size %d)", len(text))
		}
	}
}
