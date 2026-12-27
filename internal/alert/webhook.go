package alert

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

// webhookTransport is the shared *http.Transport reused across every
// webhook dispatch. Reusing one transport keeps the underlying TCP /
// TLS connections in its keepalive pool so hosts that fire hundreds
// of webhooks per hour avoid a new handshake per alert. Per-call
// timeouts stay configurable via httpClient: each call wraps the
// shared transport in a fresh *http.Client carrying the requested
// timeout. http.DefaultTransport already configures sensible
// defaults; reuse it directly rather than instantiating a separate
// pool that would shadow Go's HTTP/2 / proxy plumbing.
var webhookTransport http.RoundTripper = http.DefaultTransport

const maxWebhookResponseDrainBytes int64 = 512 << 10
const maxWebhookResponseDrainDuration = 250 * time.Millisecond

// httpClient returns a webhook client with the requested timeout
// backed by the shared transport, so the keepalive pool is shared
// across dispatches without losing per-call timeout configurability.
func httpClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: webhookTransport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// Redirect targets commonly log Referer, including its path and query.
		req.Header.Del("Referer")
		if len(via) >= 10 || req.Method != via[0].Method {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

// SetWebhookTransportForTest lets tests inject a fake RoundTripper.
// Not safe for concurrent calls; tests should set up before parallel
// dispatch and restore after.
func SetWebhookTransportForTest(rt http.RoundTripper) (restore func()) {
	prev := webhookTransport
	webhookTransport = rt
	return func() { webhookTransport = prev }
}

func closeWebhookResponseBody(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}

	if resp.Close || resp.ContentLength == 0 || resp.ContentLength > maxWebhookResponseDrainBytes {
		_ = resp.Body.Close()
		return
	}

	done := make(chan struct{})
	go func() {
		// Read one sentinel byte past the reuse limit so an exactly-at-limit
		// response still reaches the underlying EOF and can be pooled.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookResponseDrainBytes+1))
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(maxWebhookResponseDrainDuration):
		// A slow or streaming response is not worth holding alert dispatch
		// open just to preserve a keepalive connection.
	}
	_ = resp.Body.Close()
}

func SendWebhook(cfg *config.Config, subject, body string) error {
	_, err := sendWebhook(cfg, subject, body)
	return err
}

// sendWebhookFindings counts whole findings and an oversized first finding.
// Severity order can differ from input order, and Slack escapes text before
// cutting it. Measure each span once, only on a truncated delivery.
func sendWebhookFindings(cfg *config.Config, findings []Finding) ([]Finding, error) {
	hostname := cfg.Hostname
	// The hostname appears in both the title and the preamble. Limit a
	// custom label to DNS name length so the first finding always starts.
	switch cfg.Alerts.Webhook.Type {
	case "slack", "discord":
		if len(hostname) > 255 {
			hostname = strings.ToValidUTF8(hostname[:255], "") + "..."
		}
	}
	subject := buildSubject(hostname, findings)
	type span struct{ index, end int }
	var spans []span
	body := formatAlert(hostname, findings, func(index, end int) {
		spans = append(spans, span{index, end})
	})
	room, err := sendWebhook(cfg, subject, body)
	if err != nil {
		return nil, err
	}
	if room < 0 {
		return findings, nil
	}
	var sent []Finding
	start := 0
	for _, part := range spans {
		text := body[start:part.end]
		if cfg.Alerts.Webhook.Type == "slack" {
			text = slackEscape.Replace(strings.ToValidUTF8(text, "\uFFFD"))
		}
		room -= len(text)
		if room < 0 {
			break
		}
		sent = append(sent, findings[part.index])
		start = part.end
	}
	if len(sent) < len(findings) {
		incomplete := len(findings) - len(sent)
		// Waiting for an oversized first finding to fit would repeat it
		// forever and hold back the rest. Still report the truncation.
		if len(sent) == 0 && len(spans) > 0 {
			sent = append(sent, findings[spans[0].index])
		}
		return sent, fmt.Errorf("message cut before %d findings were fully delivered", incomplete)
	}
	return sent, nil
}

// room is the number of body bytes retained on truncation, or -1 for a
// complete delivery. For Slack these are bytes after escaping.
func sendWebhook(cfg *config.Config, subject, body string) (int, error) {
	endpoint := cfg.Alerts.Webhook.URL
	if endpoint == "" {
		return 0, fmt.Errorf("no webhook URL configured")
	}
	room := -1

	contentType := "application/json"
	var payload []byte
	var err error

	switch cfg.Alerts.Webhook.Type {
	case "slack":
		var text string
		text, room = slackText(subject, body)
		payload, err = json.Marshal(map[string]string{"text": text})
	case "discord":
		contentType, payload, err = discordMessage(subject, body)
		if len(body) > discordFileLimit {
			room = discordFileLimit - len(discordFileNotice)
		}
	default:
		payload, err = json.Marshal(map[string]string{
			"subject": subject,
			"body":    body,
		})
	}
	if err != nil {
		return 0, fmt.Errorf("marshaling webhook payload: %w", err)
	}

	return room, postWebhook(endpoint, contentType, payload)
}

// Chat services limit a message in characters. Counting bytes is never lower.
const (
	slackTextLimit      = 40000
	discordContentLimit = 2000
	discordFileLimit    = 8 << 20
)

const allFindingsInWebUI = "The CSM Web UI has all findings."

const discordFileNotice = "\n\nText cut. " + allFindingsInWebUI + "\n"

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// slackText escapes what Slack parses, so finding text cannot mention people
// or add links.
func slackText(subject, body string) (string, int) {
	title := "*" + slackEscape.Replace(subject) + "*"
	const notice = "Text cut. " + allFindingsInWebUI
	return formatCodeBlock(title, slackEscape.Replace(body), notice, slackTextLimit)
}

// discordMessage sends text over the message limit as an attached file, with
// its start in the message. Several messages could hit the rate limit halfway.
func discordMessage(subject, body string) (contentType string, payload []byte, err error) {
	content, cut := codeBlock("**"+subject+"**", body, "Text cut. See the attached file.", discordContentLimit)
	message, err := json.Marshal(map[string]any{
		"content":          content,
		"allowed_mentions": map[string][]string{"parse": {}},
	})
	if err != nil || !cut {
		return "application/json", message, err
	}
	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	if err = w.WriteField("payload_json", string(message)); err != nil {
		return "", nil, err
	}
	file, err := w.CreateFormFile("files[0]", "csm-alert.txt")
	if err != nil {
		return "", nil, err
	}
	if len(body) > discordFileLimit {
		body = strings.ToValidUTF8(body[:discordFileLimit-len(discordFileNotice)], "") + discordFileNotice
	}
	if _, err = io.WriteString(file, body); err != nil {
		return "", nil, err
	}
	if err = w.Close(); err != nil {
		return "", nil, err
	}
	return w.FormDataContentType(), form.Bytes(), nil
}

// codeBlock puts body in a code block it cannot close. A message over limit
// bytes loses the end of body and closes with notice.
func codeBlock(title, body, notice string, limit int) (text string, cut bool) {
	text, kept := formatCodeBlock(title, body, notice, limit)
	return text, kept >= 0
}

// formatCodeBlock returns the number of body bytes retained when cut,
// or -1 if the entire body fits.
func formatCodeBlock(title, body, notice string, limit int) (string, int) {
	const open, closeBlock = "\n```\n", "\n```"
	// Dropping an invalid byte later could join backticks into a new fence.
	escape := func(s string) string {
		return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "```", "'''")
	}
	title, body = escape(title), escape(body)
	suffix := closeBlock + "\n" + notice
	if len(title)+len(open)+len(suffix) > limit {
		title = "[CSM]"
	}
	title += open
	if len(title)+len(body)+len(closeBlock) <= limit {
		return title + body + closeBlock, -1
	}
	room := max(0, limit-len(title)-len(suffix))
	body = strings.ToValidUTF8(body[:min(len(body), room)], "")
	return title + body + suffix, len(body)
}

func postWebhook(endpoint, contentType string, body []byte) error {
	client := httpClient(10 * time.Second)
	resp, err := client.Post(endpoint, contentType, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook POST: %w", withoutURL(err))
	}
	defer closeWebhookResponseBody(resp)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %d", resp.StatusCode)
	}
	return nil
}

// A malformed redirect or peer response can quote the URL even inside
// url.Error.Err. Report only known causes, never peer-supplied text.
func withoutURL(err error) error {
	var cert *tls.CertificateVerificationError
	var dns *net.DNSError
	var network net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return errors.New("connection refused")
	case errors.As(err, &cert):
		return errors.New("certificate verification failed")
	case errors.As(err, &network) && network.Timeout():
		return errors.New("timeout")
	case errors.As(err, &dns):
		return errors.New("name resolution failed")
	case strings.Contains(err.Error(), "invalid control character"):
		return errors.New("invalid control character in URL")
	default:
		return errors.New("HTTP request failed")
	}
}

// SendWebhookJSON posts a pre-built JSON payload to the configured webhook
// URL. Senders that need a structured body (not the slack/discord subject
// envelope) use this. No-op when no URL is configured.
func SendWebhookJSON(cfg *config.Config, payload any) error {
	endpoint := cfg.Alerts.Webhook.URL
	if endpoint == "" {
		return nil
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling webhook payload: %w", err)
	}
	return postWebhook(endpoint, "application/json", body)
}

// SendPhpanelWebhookFinding posts a single finding to the configured phpanel
// endpoint, signing the body with HMAC-SHA256 in X-CSM-Signature. Stateless;
// caller is responsible for filtering / batching.
func SendPhpanelWebhookFinding(cfg *config.Config, f Finding) error {
	delivery := phpanelDeliveryConfig{
		hostname:      cfg.Hostname,
		url:           cfg.Alerts.Webhook.URL,
		hmacSecret:    cfg.Alerts.Webhook.HMACSecret,
		hmacSecretEnv: cfg.Alerts.Webhook.HMACSecretEnv,
	}
	return sendQueuedPhpanelWebhookFinding(delivery, queuedPhpanelFinding{Finding: f, Timestamp: time.Now().UTC()})
}

func sendQueuedPhpanelWebhookFinding(delivery phpanelDeliveryConfig, queued queuedPhpanelFinding) error {
	cfg := &config.Config{Hostname: delivery.hostname}
	cfg.Alerts.Webhook.URL = delivery.url
	cfg.Alerts.Webhook.HMACSecret = delivery.hmacSecret
	cfg.Alerts.Webhook.HMACSecretEnv = delivery.hmacSecretEnv
	if cfg.Alerts.Webhook.URL == "" {
		return fmt.Errorf("phpanel webhook URL not set")
	}
	secret := phpanelWebhookSecret(cfg)
	if secret == "" {
		return fmt.Errorf("phpanel webhook HMAC secret not configured")
	}
	payload := map[string]interface{}{
		"hostname":  cfg.Hostname,
		"timestamp": queued.Timestamp.Format(time.RFC3339),
		"finding":   queued.Finding,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling phpanel payload: %w", err)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	req, err := http.NewRequest(http.MethodPost, cfg.Alerts.Webhook.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("phpanel webhook request: %w", withoutURL(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSM-Signature", sig)
	req.Header.Set("X-CSM-Hostname", cfg.Hostname)
	req.Header.Set("User-Agent", "csm")

	client := httpClient(10 * time.Second)
	// A redirect may turn this POST into a login-page GET. Only the
	// configured collector can acknowledge receipt of a queued finding.
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("phpanel webhook POST: %w", withoutURL(err))
	}
	defer closeWebhookResponseBody(resp)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &phpanelHTTPError{status: resp.StatusCode}
	}
	return nil
}

// phpanelHTTPError is a response that does not acknowledge receipt.
type phpanelHTTPError struct {
	status int
}

func (e *phpanelHTTPError) Error() string {
	return fmt.Sprintf("phpanel webhook HTTP %d", e.status)
}

// permanentPhpanelRejection reports whether the panel refused the record
// itself as malformed (400), too large (413) or unprocessable (422). Any other
// failure, including auth, rate limits and server errors, can clear on retry.
func permanentPhpanelRejection(err error) bool {
	var httpErr *phpanelHTTPError
	if !errors.As(err, &httpErr) {
		return false
	}
	switch httpErr.status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

func phpanelWebhookSecret(cfg *config.Config) string {
	if cfg.Alerts.Webhook.HMACSecretEnv != "" {
		if v := os.Getenv(cfg.Alerts.Webhook.HMACSecretEnv); v != "" {
			return v
		}
	}
	return cfg.Alerts.Webhook.HMACSecret
}
