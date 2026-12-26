package alert

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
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
	return &http.Client{Timeout: timeout, Transport: webhookTransport}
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
	endpoint := cfg.Alerts.Webhook.URL
	if endpoint == "" {
		return fmt.Errorf("no webhook URL configured")
	}

	var payload []byte
	var err error

	switch cfg.Alerts.Webhook.Type {
	case "slack":
		payload, err = json.Marshal(map[string]string{
			"text": fmt.Sprintf("*%s*\n```\n%s\n```", subject, body),
		})
	case "discord":
		payload, err = json.Marshal(map[string]string{
			"content": fmt.Sprintf("**%s**\n```\n%s\n```", subject, body),
		})
	default:
		payload, err = json.Marshal(map[string]string{
			"subject": subject,
			"body":    body,
		})
	}
	if err != nil {
		return fmt.Errorf("marshaling webhook payload: %w", err)
	}

	return postWebhook(endpoint, "application/json", payload)
}

func postWebhook(endpoint, contentType string, body []byte) error {
	client := httpClient(10 * time.Second)
	// A 301, 302 or 303 turns the POST into a GET without the findings, so its
	// target cannot acknowledge them. A 307 or 308 repeats the POST.
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.Method != http.MethodPost || len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}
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

// withoutURL drops the request URL a client error quotes. Webhook and
// heartbeat URLs carry their credential in the path or query.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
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
