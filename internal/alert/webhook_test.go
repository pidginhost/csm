package alert

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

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

// discordServer applies the documented limits of an executed Discord webhook:
// content is required and holds at most 2000 characters.
func discordServer(t *testing.T) (url string, content, file *string) {
	t.Helper()
	content, file = new(string), new(string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw []byte
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			raw = []byte(r.FormValue("payload_json"))
			f, _, err := r.FormFile("files[0]")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			text, _ := io.ReadAll(f)
			*file = string(text)
		} else {
			raw, _ = io.ReadAll(r.Body)
		}
		var msg struct {
			Content         string `json:"content"`
			AllowedMentions *struct {
				Parse []string `json:"parse"`
			} `json:"allowed_mentions"`
		}
		if json.Unmarshal(raw, &msg) != nil || msg.Content == "" || utf8.RuneCountInString(msg.Content) > 2000 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if msg.AllowedMentions == nil || msg.AllowedMentions.Parse == nil || len(msg.AllowedMentions.Parse) != 0 {
			t.Errorf("message can mention people: %s", raw)
		}
		*content = msg.Content
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, content, file
}

func TestDiscordDeliversLargeBatch(t *testing.T) {
	url, content, file := discordServer(t)
	cfg := &config.Config{Hostname: "h.example", StatePath: t.TempDir()}
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.Type = "discord"
	cfg.Alerts.Webhook.URL = url
	var findings []Finding
	for i := range 40 {
		findings = append(findings, Finding{Severity: Critical, Check: "webshell", Message: fmt.Sprintf("webshell in /home/user%d/caf\u00e9.php", i)})
	}
	if err := Dispatch(cfg, findings); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if !strings.Contains(*content, "webshell in /home/user0/") || !strings.Contains(*content, "attached") {
		t.Errorf("message lacks the first finding or the pointer to the file: %q", *content)
	}
	if strings.Count(*content, "```") != 2 {
		t.Errorf("code block is not closed: %q", *content)
	}
	for _, f := range findings {
		if !strings.Contains(*file, f.Message+"\n") {
			t.Errorf("file lacks %q", f.Message)
		}
	}
}

func TestDiscordFindingTextStaysInCodeBlock(t *testing.T) {
	url, content, file := discordServer(t)
	cfg := &config.Config{}
	cfg.Alerts.Webhook.Type = "discord"
	cfg.Alerts.Webhook.URL = url
	if err := SendWebhook(cfg, "subj", "a ``` @everyone ```` b"); err != nil {
		t.Fatal(err)
	}
	if strings.Count(*content, "```") != 2 || !strings.HasPrefix(*content, "**subj**\n```\na ") {
		t.Errorf("finding text leaves the code block: %q", *content)
	}
	if *file != "" {
		t.Errorf("short message sent as a file: %q", *file)
	}
}

func TestSlackEscapesAndBoundsText(t *testing.T) {
	var text string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var msg map[string]string
		_ = json.NewDecoder(r.Body).Decode(&msg)
		text = msg["text"]
	}))
	defer srv.Close()
	cfg := &config.Config{}
	cfg.Alerts.Webhook.Type = "slack"
	cfg.Alerts.Webhook.URL = srv.URL
	if err := SendWebhook(cfg, "subj", "<!channel> ``` a && b"); err != nil {
		t.Fatal(err)
	}
	if want := "*subj*\n```\n&lt;!channel&gt; ''' a &amp;&amp; b\n```"; text != want {
		t.Errorf("text = %q, want %q", text, want)
	}
	if err := SendWebhook(cfg, "subj", "first\n"+strings.Repeat("\u00e9&", 30000)); err != nil {
		t.Fatal(err)
	}
	if n := utf8.RuneCountInString(text); n > 40000 || !utf8.ValidString(text) {
		t.Errorf("text has %d characters, valid=%v", n, utf8.ValidString(text))
	}
	if !strings.Contains(text, "\nfirst\n") || strings.Count(text, "```") != 2 || !strings.Contains(text, "cut") {
		t.Errorf("cut text lost its start, its code block or the notice: %.60q ... %q", text, text[len(text)-80:])
	}
}

func TestCutCodeBlockStaysClosedOnInvalidText(t *testing.T) {
	text, cut := codeBlock("t", "`\xff`` @everyone "+strings.Repeat("a", 200), "cut", 100)
	if !cut || strings.Count(text, "```") != 2 || !utf8.ValidString(text) {
		t.Errorf("finding text leaves the code block: %q", text)
	}
}

func TestDiscordFileSaysWhenItIsCut(t *testing.T) {
	url, _, file := discordServer(t)
	cfg := &config.Config{}
	cfg.Alerts.Webhook.Type = "discord"
	cfg.Alerts.Webhook.URL = url
	if err := SendWebhook(cfg, "subj", strings.Repeat("a", discordFileLimit+1)); err != nil {
		t.Fatal(err)
	}
	if len(*file) > discordFileLimit || !strings.HasSuffix(*file, "The CSM Web UI has all findings.\n") {
		t.Errorf("file of %d bytes ends in %q", len(*file), (*file)[max(0, len(*file)-60):])
	}
}
