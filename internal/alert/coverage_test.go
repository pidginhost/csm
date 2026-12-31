package alert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/metrics"
)

var alertLogCaptureMu sync.Mutex

// --- Severity.String unknown value --------------------------------------

func TestSeverityStringUnknown(t *testing.T) {
	if got := Severity(999).String(); got != "UNKNOWN" {
		t.Errorf("got %q, want UNKNOWN", got)
	}
}

// --- redactSensitive ---------------------------------------------------

func TestRedactSensitiveEmptyString(t *testing.T) {
	if got := redactSensitive(""); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}

func TestRedactSensitiveNoMatches(t *testing.T) {
	in := "plain log line with no secrets"
	if got := redactSensitive(in); got != in {
		t.Errorf("got %q, want unchanged", got)
	}
}

func TestRedactSensitivePassword(t *testing.T) {
	in := "POST /login password=s3cret&user=alice"
	got := redactSensitive(in)
	if strings.Contains(got, "s3cret") {
		t.Errorf("password leaked: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Errorf("redaction marker missing: %q", got)
	}
	if !strings.Contains(got, "user=alice") {
		t.Errorf("non-secret field was corrupted: %q", got)
	}
}

func TestRedactSensitiveMultiplePrefixes(t *testing.T) {
	in := "pass=aaa passwd=bbb new_password=ccc"
	got := redactSensitive(in)
	for _, secret := range []string{"aaa", "bbb", "ccc"} {
		if strings.Contains(got, secret) {
			t.Errorf("leaked secret %q in %q", secret, got)
		}
	}
}

func TestRedactSensitivePasswordFormEncoded(t *testing.T) {
	// The redactor is designed for URL/POST form data (`password=value`),
	// not JSON. Form-encoded keys stop at `&` or whitespace.
	in := `POST /login password=topsecret&other=ok`
	got := redactSensitive(in)
	if strings.Contains(got, "topsecret") {
		t.Errorf("password leaked: %q", got)
	}
	if !strings.Contains(got, "other=ok") {
		t.Errorf("non-secret field corrupted: %q", got)
	}
}

func TestRedactSensitiveCaseInsensitive(t *testing.T) {
	in := "POST Password=CaSeSeNsItIvE done"
	got := redactSensitive(in)
	if strings.Contains(got, "CaSeSeNsItIvE") {
		t.Errorf("case-insensitive redaction failed: %q", got)
	}
}

func TestRedactSensitiveMultipleOccurrencesOfSamePrefix(t *testing.T) {
	// Regression for the infinite-loop fix: two populated password=
	// pairs must both be redacted without hanging.
	in := "first password=aaa& then password=bbb done"
	got := redactSensitive(in)
	if strings.Contains(got, "aaa") {
		t.Errorf("first password leaked: %q", got)
	}
	if strings.Contains(got, "bbb") {
		t.Errorf("second password leaked: %q", got)
	}
	if strings.Count(got, "[REDACTED]") != 2 {
		t.Errorf("expected 2 [REDACTED] markers, got %q", got)
	}
}

func TestRedactSensitiveEmptyValueThenPopulated(t *testing.T) {
	// Regression for the empty-value search-advance fix: an empty
	// value first, then a populated one later, should still redact the
	// populated one instead of bailing out.
	in := "password=& then password=real-secret done"
	got := redactSensitive(in)
	if strings.Contains(got, "real-secret") {
		t.Errorf("later populated password not redacted: %q", got)
	}
}

func TestRedactSensitiveEmptyPasswordValueUnchanged(t *testing.T) {
	in := "password=&next=1"
	if got := redactSensitive(in); got != in {
		t.Errorf("empty-value-only case should return unchanged, got %q", got)
	}
}

func TestRedactSensitiveTokenValues(t *testing.T) {
	in := "token_value=abc123xyz stuff"
	got := redactSensitive(in)
	if strings.Contains(got, "abc123xyz") {
		t.Errorf("token leaked: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Errorf("redaction marker missing: %q", got)
	}
}

func TestRedactSensitiveAPIToken(t *testing.T) {
	in := "api_token=longerAPItoken123 next"
	got := redactSensitive(in)
	if strings.Contains(got, "longerAPItoken123") {
		t.Errorf("api token leaked: %q", got)
	}
}

// --- checkRateLimit ----------------------------------------------------

func TestCheckRateLimitAllowsUpToCap(t *testing.T) {
	dir := t.TempDir()
	// Reset any leftover ratelimit state from other tests.
	resetRateLimit(t, dir)

	for i := 0; i < 3; i++ {
		if !checkRateLimit(dir, 3) {
			t.Errorf("call %d should be allowed", i)
		}
	}
	if checkRateLimit(dir, 3) {
		t.Error("4th call within same hour should be rejected")
	}
}

func TestCheckRateLimitResetsOnNewHour(t *testing.T) {
	dir := t.TempDir()
	resetRateLimit(t, dir)

	// Seed a prior-hour state.
	prior := rateLimitState{
		Hour:  time.Now().Add(-2 * time.Hour).Format("2006-01-02T15"),
		Count: 100,
	}
	data, _ := json.Marshal(prior)
	if err := os.WriteFile(filepath.Join(dir, "ratelimit.json"), data, 0600); err != nil {
		t.Fatal(err)
	}

	// Next call should be allowed — new hour resets the counter.
	if !checkRateLimit(dir, 10) {
		t.Error("new-hour call should be allowed")
	}
}

func TestCheckRateLimitCorruptJSON(t *testing.T) {
	dir := t.TempDir()
	resetRateLimit(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "ratelimit.json"), []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}
	// Corrupt state should be treated as fresh.
	if !checkRateLimit(dir, 5) {
		t.Error("call with corrupt state should be allowed")
	}
}

// resetRateLimit wipes the ratelimit.json file and resets the package-level
// mutex so state from earlier tests doesn't leak in.
func resetRateLimit(t *testing.T, dir string) {
	t.Helper()
	_ = os.Remove(filepath.Join(dir, "ratelimit.json"))
}

// --- SendEmail ---------------------------------------------------------

func TestSendEmailRejectsNoRecipients(t *testing.T) {
	cfg := &config.Config{}
	cfg.Alerts.Email.From = "csm@example.com"
	cfg.Alerts.Email.SMTP = "127.0.0.1:25"
	if err := SendEmail(cfg, "sub", "body"); err == nil {
		t.Fatal("empty To should error")
	}
}

func TestSendEmailDialFailureReturnsError(t *testing.T) {
	cfg := &config.Config{}
	cfg.Alerts.Email.To = []string{"a@b.test"}
	cfg.Alerts.Email.From = "csm@example.com"
	cfg.Alerts.Email.SMTP = "127.0.0.1:1" // nothing listens
	err := SendEmail(cfg, "sub", "body")
	if err == nil {
		t.Fatal("dial failure should error")
	}
	if !strings.Contains(err.Error(), "smtp dial") {
		t.Errorf("err = %v, want smtp dial ... prefix", err)
	}
}

func TestSendEmailFallbackDialSuccess(t *testing.T) {
	// Spin up a tiny TCP listener that speaks just enough SMTP to satisfy
	// smtp.SendMail's unauthenticated fallback path.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go runFakeSMTP(t, ln, done)

	cfg := &config.Config{}
	cfg.Alerts.Email.To = []string{"to@example.com"}
	cfg.Alerts.Email.From = "csm@example.com"
	cfg.Alerts.Email.SMTP = ln.Addr().String()

	if err := SendEmail(cfg, "subject", "body"); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}
	<-done
}

// runFakeSMTP accepts a single connection and mimics an open-relay SMTP
// server enough to satisfy smtp.SendMail's primary path. The Go smtp
// package tries EHLO then HELO then MAIL/RCPT/DATA/QUIT.
func runFakeSMTP(t *testing.T, ln net.Listener, done chan<- struct{}) {
	t.Helper()
	defer close(done)
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	write := func(s string) { _, _ = conn.Write([]byte(s)) }
	read := func() string {
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		return string(buf[:n])
	}

	write("220 fake SMTP ready\r\n")
	for i := 0; i < 20; i++ {
		line := read()
		if line == "" {
			return
		}
		lower := strings.ToLower(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(lower, "ehlo"), strings.HasPrefix(lower, "helo"):
			write("250-fake\r\n250 OK\r\n")
		case strings.HasPrefix(lower, "mail from"), strings.HasPrefix(lower, "rcpt to"):
			write("250 OK\r\n")
		case strings.HasPrefix(lower, "data"):
			write("354 End data with <CR><LF>.<CR><LF>\r\n")
			// Consume until . on a line by itself.
			for j := 0; j < 10; j++ {
				part := read()
				if strings.Contains(part, "\r\n.\r\n") {
					break
				}
			}
			write("250 OK\r\n")
		case strings.HasPrefix(lower, "quit"):
			write("221 bye\r\n")
			return
		default:
			write("250 OK\r\n")
		}
	}
}

// --- SendWebhook -------------------------------------------------------

func TestSendWebhookRequiresURL(t *testing.T) {
	cfg := &config.Config{}
	if err := SendWebhook(cfg, "sub", "body"); err == nil {
		t.Fatal("empty URL should error")
	}
}

func TestSendWebhookGenericPayload(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &config.Config{}
	cfg.Alerts.Webhook.URL = srv.URL
	cfg.Alerts.Webhook.Type = ""

	if err := SendWebhook(cfg, "test subject", "test body"); err != nil {
		t.Fatal(err)
	}
	if got["subject"] != "test subject" {
		t.Errorf("subject = %q", got["subject"])
	}
	if got["body"] != "test body" {
		t.Errorf("body = %q", got["body"])
	}
}

func TestSendWebhookSlackPayload(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
	}))
	defer srv.Close()

	cfg := &config.Config{}
	cfg.Alerts.Webhook.URL = srv.URL
	cfg.Alerts.Webhook.Type = "slack"
	if err := SendWebhook(cfg, "subj", "body"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got["text"], "subj") {
		t.Errorf("slack text = %q", got["text"])
	}
}

func TestSendWebhookDiscordPayload(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
	}))
	defer srv.Close()

	cfg := &config.Config{}
	cfg.Alerts.Webhook.URL = srv.URL
	cfg.Alerts.Webhook.Type = "discord"
	if err := SendWebhook(cfg, "subj", "body"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got["content"], "subj") {
		t.Errorf("discord content = %q", got["content"])
	}
}

func TestSendWebhookNon200ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfg := &config.Config{}
	cfg.Alerts.Webhook.URL = srv.URL
	err := SendWebhook(cfg, "sub", "body")
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("err = %v, want 500", err)
	}
}

func TestSendWebhookDialFailure(t *testing.T) {
	cfg := &config.Config{}
	cfg.Alerts.Webhook.URL = "http://127.0.0.1:1/hook"
	if err := SendWebhook(cfg, "s", "b"); err == nil {
		t.Fatal("dial failure should error")
	}
}

func TestSendWebhookReusesTransportConnectionAfterResponseDrain(t *testing.T) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	restore := SetWebhookTransportForTest(tr)
	t.Cleanup(func() {
		restore()
		tr.CloseIdleConnections()
	})

	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
		}
	}
	srv.Start()
	defer srv.Close()

	cfg := &config.Config{}
	cfg.Alerts.Webhook.URL = srv.URL
	for i := 0; i < 2; i++ {
		if err := SendWebhook(cfg, "subject", "body"); err != nil {
			t.Fatal(err)
		}
	}

	mu.Lock()
	got := len(conns)
	mu.Unlock()
	if got != 1 {
		t.Fatalf("new TCP connections = %d, want 1", got)
	}
}

// Chunked keepalive webhook responses report ContentLength == -1.
// The body must still be drained so the keepalive pool can reuse the TCP
// connection; otherwise every per-finding webhook pays a fresh handshake.
func TestSendWebhookReusesConnectionWithChunkedResponse(t *testing.T) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	restore := SetWebhookTransportForTest(tr)
	t.Cleanup(func() {
		restore()
		tr.CloseIdleConnections()
	})

	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		// No Content-Length set + Flush => chunked transfer encoding, so the
		// client sees ContentLength == -1.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-chunked"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
		}
	}
	srv.Start()
	defer srv.Close()

	cfg := &config.Config{}
	cfg.Alerts.Webhook.URL = srv.URL
	for i := 0; i < 2; i++ {
		if err := SendWebhook(cfg, "subject", "body"); err != nil {
			t.Fatal(err)
		}
	}

	mu.Lock()
	got := len(conns)
	mu.Unlock()
	if got != 1 {
		t.Fatalf("new TCP connections = %d, want 1 (chunked body not drained for reuse)", got)
	}
}

func TestCloseWebhookResponseBodySkipsConnectionCloseDrain(t *testing.T) {
	body := newBlockingReadCloser()
	resp := &http.Response{Body: body, ContentLength: -1, Close: true}

	assertCloseWebhookResponseBodyReturns(t, resp, body, 500*time.Millisecond)

	if got := body.reads.Load(); got != 0 {
		t.Fatalf("body reads = %d, want 0 for connection-close response", got)
	}
}

func TestCloseWebhookResponseBodySkipsOversizedKnownLengthDrain(t *testing.T) {
	body := newBlockingReadCloser()
	resp := &http.Response{Body: body, ContentLength: maxWebhookResponseDrainBytes + 1}

	assertCloseWebhookResponseBodyReturns(t, resp, body, 500*time.Millisecond)

	if got := body.reads.Load(); got != 0 {
		t.Fatalf("body reads = %d, want 0 for oversized response", got)
	}
}

func TestCloseWebhookResponseBodyStopsSlowUnknownLengthDrain(t *testing.T) {
	body := newBlockingReadCloser()
	resp := &http.Response{Body: body, ContentLength: -1}

	assertCloseWebhookResponseBodyReturns(t, resp, body, maxWebhookResponseDrainDuration+500*time.Millisecond)
}

func TestCloseWebhookResponseBodyReadsEOFAtDrainLimit(t *testing.T) {
	body := &eofTrackingBody{r: bytes.NewReader(make([]byte, int(maxWebhookResponseDrainBytes)))}
	resp := &http.Response{Body: body, ContentLength: maxWebhookResponseDrainBytes}

	closeWebhookResponseBody(resp)

	if !body.sawEOF.Load() {
		t.Fatal("body EOF was not reached for an exactly-at-limit response")
	}
}

func assertCloseWebhookResponseBodyReturns(t *testing.T, resp *http.Response, body *blockingReadCloser, timeout time.Duration) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		closeWebhookResponseBody(resp)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(timeout):
		_ = body.Close()
		<-done
		t.Fatalf("closeWebhookResponseBody did not return within %s", timeout)
	}
}

type blockingReadCloser struct {
	closed chan struct{}
	once   sync.Once
	reads  atomic.Int32
}

func newBlockingReadCloser() *blockingReadCloser {
	return &blockingReadCloser{closed: make(chan struct{})}
}

func (b *blockingReadCloser) Read(_ []byte) (int, error) {
	b.reads.Add(1)
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *blockingReadCloser) Close() error {
	b.once.Do(func() {
		close(b.closed)
	})
	return nil
}

type eofTrackingBody struct {
	r      *bytes.Reader
	sawEOF atomic.Bool
}

func (b *eofTrackingBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		b.sawEOF.Store(true)
	}
	return n, err
}

func (b *eofTrackingBody) Close() error {
	return nil
}

// --- Dispatch ----------------------------------------------------------

func TestDispatchAllDisabledIsNoOp(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Alerts.MaxPerHour = 10
	cfg.Alerts.Email.Enabled = false
	cfg.Alerts.Webhook.Enabled = false
	if err := Dispatch(cfg, []Finding{{Check: "c", Message: "m", Severity: Critical}}); err != nil {
		t.Errorf("dispatch with nothing enabled = %v, want nil", err)
	}
}

func TestDispatchEmptyFindingsIsNoOp(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Alerts.MaxPerHour = 10
	cfg.Alerts.Email.Enabled = true
	cfg.Alerts.Email.To = []string{"to@example.test"}
	cfg.Alerts.Email.From = "csm@example.com"
	cfg.Alerts.Email.SMTP = "127.0.0.1:1"
	if err := Dispatch(cfg, nil); err != nil {
		t.Errorf("nil findings = %v, want nil", err)
	}
}

func TestDispatchSendsWebhook(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
	}))
	defer srv.Close()

	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 10
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = srv.URL

	err := Dispatch(cfg, []Finding{{Check: "c", Message: "m", Severity: Critical, Timestamp: time.Now()}})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if !hit {
		t.Error("webhook handler was not invoked")
	}
}

func TestDispatchDedupes(t *testing.T) {
	var count int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		count++
		// The posted body must not contain the duplicated message twice
		// (we only care about this indirectly: Dispatch dedupes before
		// formatting, so only one unique finding should show up).
		if strings.Count(string(body), "dup-msg") < 1 {
			t.Errorf("webhook body missing finding: %s", body)
		}
	}))
	defer srv.Close()

	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 10
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = srv.URL

	f := Finding{Check: "c", Message: "dup-msg", Severity: Critical, Timestamp: time.Now()}
	if err := Dispatch(cfg, []Finding{f, f, f}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		t.Errorf("webhook called %d times, want 1", count)
	}
}

func TestDispatchRateLimitsNonCritical(t *testing.T) {
	var count int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
	}))
	defer srv.Close()

	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 2
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = srv.URL

	nonCritical := Finding{Check: "c", Message: "m", Severity: Warning, Timestamp: time.Now()}
	for i := 0; i < 5; i++ {
		// Each Dispatch with a unique message so Dedupe doesn't merge them.
		f := nonCritical
		f.Message = "m" + string(rune('0'+i))
		_ = Dispatch(cfg, []Finding{f})
	}
	if count != 2 {
		t.Errorf("webhook called %d times, want 2 (rate limit)", count)
	}
}

func TestDispatchFailedSendDoesNotConsumeRateLimit(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			http.Error(w, "temporary failure", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 1
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = srv.URL

	first := Finding{Check: "c", Message: "first", Severity: Warning, Timestamp: time.Now()}
	if err := Dispatch(cfg, []Finding{first}); err == nil {
		t.Fatal("first dispatch should return the webhook error")
	}
	if got := readRateLimitCount(t, cfg.StatePath); got != 0 {
		t.Fatalf("rate-limit count after failed dispatch = %d, want 0", got)
	}

	second := Finding{Check: "c", Message: "second", Severity: Warning, Timestamp: time.Now()}
	if err := Dispatch(cfg, []Finding{second}); err != nil {
		t.Fatalf("second dispatch should still have a rate-limit slot: %v", err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("webhook requests = %d, want 2", got)
	}
	if got := readRateLimitCount(t, cfg.StatePath); got != 1 {
		t.Fatalf("rate-limit count after successful dispatch = %d, want 1", got)
	}
}

func TestDispatchConcurrentNonCriticalReservationsHonorBudget(t *testing.T) {
	const callers = 8

	var requests atomic.Int32
	var firstRequest sync.Once
	firstRequestSeen := make(chan struct{})
	releaseWebhook := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		firstRequest.Do(func() { close(firstRequestSeen) })
		<-releaseWebhook
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 1
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = srv.URL

	start := make(chan struct{})
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			finding := Finding{
				Check:     "c",
				Message:   "message " + string(rune('a'+i)),
				Severity:  Warning,
				Timestamp: time.Now(),
			}
			if err := Dispatch(cfg, []Finding{finding}); err != nil {
				errs <- err
			}
		}(i)
	}

	close(start)
	select {
	case <-firstRequestSeen:
	case <-time.After(time.Second):
		close(releaseWebhook)
		wg.Wait()
		t.Fatal("no webhook request reached the server")
	}

	time.Sleep(100 * time.Millisecond)
	if got := requests.Load(); got != 1 {
		close(releaseWebhook)
		wg.Wait()
		t.Fatalf("webhook requests before first dispatch completed = %d, want 1", got)
	}

	close(releaseWebhook)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("Dispatch returned error: %v", err)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("webhook requests = %d, want 1", got)
	}
	if got := readRateLimitCount(t, cfg.StatePath); got != 1 {
		t.Fatalf("rate-limit count = %d, want 1", got)
	}
}

func TestDispatchCriticalAlwaysGoesThrough(t *testing.T) {
	var count int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
	}))
	defer srv.Close()

	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 1
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = srv.URL

	// First dispatch eats the entire hour budget.
	_ = Dispatch(cfg, []Finding{{Check: "a", Message: "a", Severity: Warning, Timestamp: time.Now()}})

	// Critical finding must still be delivered even with rate limit exhausted.
	crit := Finding{Check: "b", Message: "b", Severity: Critical, Timestamp: time.Now()}
	_ = Dispatch(cfg, []Finding{crit})

	if count != 2 {
		t.Errorf("webhook count = %d, want 2 (critical bypass)", count)
	}
}

type countingWebhookTransport struct {
	requests *atomic.Int32
}

func (t countingWebhookTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.requests.Add(1)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

func TestDispatchHighIPReputationAlwaysGoesThrough(t *testing.T) {
	var count atomic.Int32
	restore := SetWebhookTransportForTest(countingWebhookTransport{requests: &count})
	t.Cleanup(restore)

	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 1
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = "https://collector.invalid/findings"

	if err := Dispatch(cfg, []Finding{{Check: "a", Message: "budget", Severity: Warning, Timestamp: time.Now()}}); err != nil {
		t.Fatalf("budget dispatch: %v", err)
	}
	if got := readRateLimitCount(t, cfg.StatePath); got != 1 {
		t.Fatalf("rate-limit count before reputation sighting = %d, want exhausted budget", got)
	}
	if err := Dispatch(cfg, []Finding{{Check: "ip_reputation", Message: "sighting", Severity: High, Timestamp: time.Now()}}); err != nil {
		t.Fatalf("ip_reputation dispatch: %v", err)
	}

	if got := count.Load(); got != 2 {
		t.Errorf("webhook count = %d, want 2 (ip_reputation bypass)", got)
	}
}

func TestDispatchEmailErrorIsReturned(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 10
	cfg.Alerts.Email.Enabled = true
	cfg.Alerts.Email.To = []string{"a@b.test"}
	cfg.Alerts.Email.From = "csm@example.com"
	cfg.Alerts.Email.SMTP = "127.0.0.1:1" // unreachable
	err := Dispatch(cfg, []Finding{{Check: "c", Message: "m", Severity: Critical, Timestamp: time.Now()}})
	if err == nil {
		t.Fatal("unreachable SMTP should propagate error")
	}
	if !strings.Contains(err.Error(), "email:") {
		t.Errorf("err = %v, want 'email:' prefix", err)
	}
}

func readRateLimitCount(t *testing.T, dir string) int {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(dir, "ratelimit.json"))
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	var state rateLimitState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	return state.Count
}

// --- SendHeartbeat -----------------------------------------------------

func TestSendHeartbeatDisabledIsNoOp(t *testing.T) {
	cfg := &config.Config{}
	cfg.Alerts.Heartbeat.Enabled = false
	cfg.Alerts.Heartbeat.URL = "http://192.0.2.1/hb"

	var count atomic.Int32
	restore := SetWebhookTransportForTest(countingWebhookTransport{requests: &count})
	defer restore()

	SendHeartbeat(cfg)
	if got := count.Load(); got != 0 {
		t.Fatalf("disabled heartbeat sent %d requests, want 0", got)
	}

	// The same config sends once enabled, so the zero above is the switch.
	cfg.Alerts.Heartbeat.Enabled = true
	SendHeartbeat(cfg)
	if got := count.Load(); got != 1 {
		t.Fatalf("enabled heartbeat sent %d requests, want 1", got)
	}
}

func TestSendHeartbeatEmptyURLIsNoOp(t *testing.T) {
	cfg := &config.Config{}
	cfg.Alerts.Heartbeat.Enabled = true
	cfg.Alerts.Heartbeat.URL = ""

	var count atomic.Int32
	restore := SetWebhookTransportForTest(countingWebhookTransport{requests: &count})
	defer restore()

	SendHeartbeat(cfg)
	if got := count.Load(); got != 0 {
		t.Fatalf("heartbeat with no URL sent %d requests, want 0", got)
	}
}

func TestSendHeartbeatHitsURL(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
	}))
	defer srv.Close()

	cfg := &config.Config{}
	cfg.Alerts.Heartbeat.Enabled = true
	cfg.Alerts.Heartbeat.URL = srv.URL
	SendHeartbeat(cfg)
	if !hit {
		t.Error("heartbeat URL was not hit")
	}
}

func TestSendHeartbeatHTTPErrorIsSwallowed(t *testing.T) {
	cfg := &config.Config{}
	cfg.Alerts.Heartbeat.Enabled = true
	cfg.Alerts.Heartbeat.URL = "http://192.0.2.1/hb"

	var attempts atomic.Int32
	restore := SetWebhookTransportForTest(phpanelHealthTransport(func(r *http.Request) (*http.Response, error) {
		attempts.Add(1)
		return nil, fmt.Errorf("connection refused")
	}))
	defer restore()

	// One attempt, no retry storm, and the transport error does not escape.
	SendHeartbeat(cfg)
	if got := attempts.Load(); got != 1 {
		t.Fatalf("failing heartbeat made %d attempts, want 1", got)
	}
}

// --- SplitByClass / loadBlockedIPs ------------------------------------

func TestSplitByClassKeepsUnblockedFindingImmediate(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	finding := Finding{Check: "ip_reputation", Message: "203.0.113.4 flagged"}
	assertSplit(t, cfg, []Finding{finding}, []Finding{finding}, nil)
}

// The class must key on the actual block state, not on auto-response
// intent: with block_ips enabled, a reputation finding for an IP that was
// never blocked (dry-run, rate-limited, verdict-allowed) still needs the
// operator's attention.
func TestSplitByClassAutoResponseKeepsUnblockedReputationImmediate(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(
		filepath.Join(dir, "blocked_ips.json"),
		[]byte(`{"ips":[{"ip":"198.51.100.99","expires_at":"2099-01-01T00:00:00Z"}]}`),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{StatePath: dir}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	unblocked := Finding{Check: "ip_reputation", Message: "203.0.113.4 flagged", Severity: Warning}
	blocked := Finding{Check: "ip_reputation", Message: "198.51.100.99 flagged", Severity: Warning}
	malware := Finding{Check: "malware", Message: "shell.php", Severity: Critical}
	assertSplit(t, cfg, []Finding{unblocked, blocked, malware}, []Finding{unblocked, malware}, []Finding{blocked})
}

// A same-batch applied block answers the matching reputation finding: the
// block landed this cycle.
func TestSplitByClassSameBatchBlockMovesReputationToSummary(t *testing.T) {
	withSummaryNoticePolicy(t, summaryNoticeForTest)
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	findings := []Finding{
		{Check: "auto_block", Message: "AUTO-BLOCK: 203.0.113.7 blocked (expires in 24h)", Severity: Critical},
		{Check: "ip_reputation", Message: "203.0.113.7 flagged", Severity: Warning},
	}
	assertSplit(t, cfg, findings, nil, findings)
}

func TestSplitByClassAppliedBlockNoticeIsSummary(t *testing.T) {
	withSummaryNoticePolicy(t, summaryNoticeForTest)
	cfg := &config.Config{StatePath: t.TempDir()}
	notice := Finding{Check: "auto_block", Message: "AUTO-BLOCK: 203.0.113.4", Severity: Critical}
	other := Finding{Check: "other", Message: "keep me"}
	assertSplit(t, cfg, []Finding{notice, other}, []Finding{other}, []Finding{notice})
}

func TestSplitByClassWithKnownBlockedIP(t *testing.T) {
	dir := t.TempDir()
	// Seed blocked_ips.json.
	body := `{"ips":[{"ip":"203.0.113.5","expires_at":"2099-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(filepath.Join(dir, "blocked_ips.json"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{StatePath: dir}
	blocked := Finding{Check: "ip_reputation", Message: "ip=203.0.113.5 flagged"}
	unblocked := Finding{Check: "ip_reputation", Message: "ip=203.0.113.6 flagged"}
	assertSplit(t, cfg, []Finding{blocked, unblocked}, []Finding{unblocked}, []Finding{blocked})
}

func TestLoadBlockedIPsSkipsExpired(t *testing.T) {
	dir := t.TempDir()
	body := `{"ips":[
		{"ip":"1.1.1.1","expires_at":"2099-01-01T00:00:00Z"},
		{"ip":"2.2.2.2","expires_at":"2000-01-01T00:00:00Z"}
	]}`
	if err := os.WriteFile(filepath.Join(dir, "blocked_ips.json"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	ips := loadBlockedIPs(dir)
	if !ips["1.1.1.1"] {
		t.Error("1.1.1.1 should be loaded")
	}
	if ips["2.2.2.2"] {
		t.Error("2.2.2.2 is expired, should be skipped")
	}
}

func TestLoadBlockedIPsInjectedFunc(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = func() map[string]bool {
		return map[string]bool{"9.9.9.9": true}
	}
	t.Cleanup(func() { BlockedIPsFunc = orig })

	ips := loadBlockedIPs(t.TempDir())
	if !ips["9.9.9.9"] {
		t.Error("injected BlockedIPsFunc should take precedence")
	}
}

func TestLoadBlockedIPsFirewallStateFlatFile(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = nil
	t.Cleanup(func() { BlockedIPsFunc = orig })

	dir := t.TempDir()
	fwDir := filepath.Join(dir, "firewall")
	if err := os.MkdirAll(fwDir, 0700); err != nil {
		t.Fatal(err)
	}
	body := `{"blocked":[{"ip":"7.7.7.7","expires_at":"2099-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(filepath.Join(fwDir, "state.json"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	ips := loadBlockedIPs(dir)
	if !ips["7.7.7.7"] {
		t.Errorf("should load from firewall state.json: %v", ips)
	}
}

func TestLoadBlockedIPsMalformed(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = nil
	t.Cleanup(func() { BlockedIPsFunc = orig })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blocked_ips.json"), []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}
	var ips map[string]bool
	logs := captureAlertLogs(t, func() {
		ips = loadBlockedIPs(dir)
	})
	if len(ips) != 0 {
		t.Errorf("malformed file should yield empty, got %v", ips)
	}
	if !strings.Contains(logs, "blocked_ips.json unparseable") {
		t.Fatalf("missing blocked_ips.json warning: %q", logs)
	}
}

func TestSplitByClassMalformedBlockedFileWarnsOnceAndKeepsFindingImmediate(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = nil
	t.Cleanup(func() { BlockedIPsFunc = orig })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blocked_ips.json"), []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{StatePath: dir}
	findings := []Finding{{Check: "ip_reputation", Message: "203.0.113.5 flagged"}}

	logs := captureAlertLogs(t, func() {
		assertSplit(t, cfg, findings, findings, nil)
	})

	if count := strings.Count(logs, "count as unhandled"); count != 1 {
		t.Fatalf("degraded-state warning count = %d, want 1; logs: %q", count, logs)
	}
}

func TestLoadBlockedIPsMalformedFirewallStateWarns(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = nil
	t.Cleanup(func() { BlockedIPsFunc = orig })

	dir := t.TempDir()
	fwDir := filepath.Join(dir, "firewall")
	if err := os.MkdirAll(fwDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fwDir, "state.json"), []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}

	var ips map[string]bool
	logs := captureAlertLogs(t, func() {
		ips = loadBlockedIPs(dir)
	})

	if len(ips) != 0 {
		t.Fatalf("malformed firewall state should yield empty map, got %v", ips)
	}
	if !strings.Contains(logs, "saved firewall blocks unavailable") {
		t.Fatalf("missing firewall-state warning: %q", logs)
	}
}

func TestSplitByClassMalformedBlockedEntriesKeepsPendingFindingImmediate(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = nil
	t.Cleanup(func() { BlockedIPsFunc = orig })

	dir := t.TempDir()
	body := `{"ips":[{"ip":"203.0.113.5","expires_at":"not-a-time"}],"pending":[{"ip":"203.0.113.8"}]}`
	if err := os.WriteFile(filepath.Join(dir, "blocked_ips.json"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{StatePath: dir}
	findings := []Finding{{Check: "ip_reputation", Message: "203.0.113.8 queued for block"}}

	logs := captureAlertLogs(t, func() {
		assertSplit(t, cfg, findings, findings, nil)
	})

	if !strings.Contains(logs, "blocked entries unparseable") {
		t.Fatalf("missing blocked-entry warning: %q", logs)
	}
}

func TestSplitByClassPendingIPsStayImmediate(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = nil
	t.Cleanup(func() { BlockedIPsFunc = orig })

	dir := t.TempDir()
	body := `{"ips":[{"ip":"203.0.113.9","expires_at":"2099-01-01T00:00:00Z"}],"pending":[{"ip":"203.0.113.8"}]}`
	if err := os.WriteFile(filepath.Join(dir, "blocked_ips.json"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{StatePath: dir}
	findings := []Finding{{Check: "ip_reputation", Message: "203.0.113.8 scanning"}}
	assertSplit(t, cfg, findings, findings, nil)
}

func TestSplitByClassLearnsFromAutoBlockBatch(t *testing.T) {
	withSummaryNoticePolicy(t, summaryNoticeForTest)
	cfg := &config.Config{StatePath: t.TempDir()}

	// The notice is summary by its own class and the reputation finding by
	// the block learned from it.
	findings := []Finding{
		{Check: "auto_block", Message: "AUTO-BLOCK: 203.0.113.9 brute force", Severity: Critical},
		{Check: "ip_reputation", Message: "203.0.113.9 was flagged"},
	}
	assertSplit(t, cfg, findings, nil, findings)
}

func TestSplitByClassSubnetBlockMovesReputationInSameBatch(t *testing.T) {
	withSummaryNoticePolicy(t, summaryNoticeForTest)
	cfg := &config.Config{StatePath: t.TempDir()}

	subnet := Finding{
		Severity: Critical,
		Check:    "auto_block",
		Message:  "AUTO-BLOCK-SUBNET: 203.0.113.0/24 blocked",
	}
	inside := Finding{
		Severity: Warning,
		Check:    "ip_reputation",
		Message:  "Known malicious IP accessing server: 203.0.113.42 (from abuseipdb)",
	}
	outside := Finding{
		Severity: Warning,
		Check:    "ip_reputation",
		Message:  "Known malicious IP accessing server: 198.51.100.40 (from abuseipdb)",
	}
	// The address inside the just-blocked /24 is handled; the other
	// subnet's finding stays immediate.
	assertSplit(t, cfg, []Finding{subnet, inside, outside}, []Finding{outside}, []Finding{subnet, inside})
}

func TestSplitByClassDryRunSubnetNoticeKeepsReputationImmediate(t *testing.T) {
	withSummaryNoticePolicy(t, summaryNoticeForTest)
	cfg := &config.Config{StatePath: t.TempDir()}

	notice := Finding{
		Severity: Warning,
		Check:    "auto_block",
		Message:  "AUTO-BLOCK-SUBNET [dry-run]: 203.0.113.0/24 would be blocked",
	}
	reputation := Finding{
		Severity: Warning,
		Check:    "ip_reputation",
		Message:  "Known malicious IP accessing server: 203.0.113.42 (from abuseipdb)",
	}
	assertSplit(t, cfg, []Finding{notice, reputation}, []Finding{reputation}, []Finding{notice})
}

func TestSplitByClassExactIPMatchOnly(t *testing.T) {
	// Blocked 192.0.2.1 must not answer a finding about the unrelated
	// 192.0.2.10; substring matching used to swallow such alerts.
	orig := BlockedIPsFunc
	BlockedIPsFunc = func() map[string]bool {
		return map[string]bool{"192.0.2.1": true}
	}
	t.Cleanup(func() { BlockedIPsFunc = orig })

	cfg := &config.Config{StatePath: t.TempDir()}
	unrelated := Finding{Check: "ip_reputation", Message: "Known malicious IP accessing server: 192.0.2.10 (source: abuseipdb)"}
	blocked := Finding{Check: "ip_reputation", Message: "Known malicious IP accessing server: 192.0.2.1 (source: abuseipdb)"}
	assertSplit(t, cfg, []Finding{unrelated, blocked}, []Finding{unrelated}, []Finding{blocked})
}

func TestSplitByClassNoParseableIPFailsOpen(t *testing.T) {
	// A reputation finding whose message has no parseable IP is never
	// handled: fail open to alerting.
	orig := BlockedIPsFunc
	BlockedIPsFunc = func() map[string]bool {
		return map[string]bool{"192.0.2.1": true}
	}
	t.Cleanup(func() { BlockedIPsFunc = orig })

	cfg := &config.Config{StatePath: t.TempDir()}
	findings := []Finding{
		{Check: "ip_reputation", Message: "reputation source degraded, no address available"},
	}
	assertSplit(t, cfg, findings, findings, nil)
}

func TestSplitByClassUsesStructuredSourceIP(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = func() map[string]bool {
		return map[string]bool{"2001:db8::": true}
	}
	t.Cleanup(func() { BlockedIPsFunc = orig })

	cfg := &config.Config{StatePath: t.TempDir()}
	findings := []Finding{
		{
			Check:    "ip_reputation",
			Message:  "Known malicious source detected by threat feed",
			SourceIP: "2001:db8::",
		},
	}
	assertSplit(t, cfg, findings, nil, findings)
}

func TestSplitByClassStructuredSourceIPIsAuthoritative(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = func() map[string]bool {
		return map[string]bool{"198.51.100.1": true}
	}
	t.Cleanup(func() { BlockedIPsFunc = orig })

	cfg := &config.Config{StatePath: t.TempDir()}
	findings := []Finding{
		{
			Check:    "ip_reputation",
			Message:  "Known malicious IP accessing server: 198.51.100.1 (via proxy)",
			SourceIP: "203.0.113.8",
		},
	}
	assertSplit(t, cfg, findings, findings, nil)
}

func TestSplitByClassIPv6CanonicalMatch(t *testing.T) {
	// IPv6 comparison must be canonical: a long-form blocked entry
	// answers the short-form finding, while a distinct address that
	// merely shares a textual prefix (2001:db8::12 vs 2001:db8::1) stays
	// immediate.
	orig := BlockedIPsFunc
	BlockedIPsFunc = func() map[string]bool {
		return map[string]bool{
			"2001:db8:0:0:0:0:0:1": true,
		}
	}
	t.Cleanup(func() { BlockedIPsFunc = orig })

	cfg := &config.Config{StatePath: t.TempDir()}
	blocked := Finding{Check: "ip_reputation", Message: "Known malicious IP accessing server: 2001:db8::1 (source: abuseipdb)"}
	other := Finding{Check: "ip_reputation", Message: "Known malicious IP accessing server: 2001:db8::12 (source: abuseipdb)"}
	assertSplit(t, cfg, []Finding{blocked, other}, []Finding{other}, []Finding{blocked})
}

func TestSplitByClassIPv6TrailingCompression(t *testing.T) {
	orig := BlockedIPsFunc
	BlockedIPsFunc = func() map[string]bool {
		return map[string]bool{"2001:db8::": true}
	}
	t.Cleanup(func() { BlockedIPsFunc = orig })

	cfg := &config.Config{StatePath: t.TempDir()}
	findings := []Finding{
		{Check: "ip_reputation", Message: "Known malicious IP accessing server: 2001:db8:: (source: abuseipdb)"},
	}
	assertSplit(t, cfg, findings, nil, findings)
}

func captureAlertLogs(t *testing.T, fn func()) string {
	t.Helper()

	alertLogCaptureMu.Lock()
	defer alertLogCaptureMu.Unlock()

	origStderr := os.Stderr
	oldFormat, hadFormat := os.LookupEnv("CSM_LOG_FORMAT")
	oldLevel, hadLevel := os.LookupEnv("CSM_LOG_LEVEL")
	restoreEnv := func() {
		if hadFormat {
			_ = os.Setenv("CSM_LOG_FORMAT", oldFormat)
		} else {
			_ = os.Unsetenv("CSM_LOG_FORMAT")
		}
		if hadLevel {
			_ = os.Setenv("CSM_LOG_LEVEL", oldLevel)
		} else {
			_ = os.Unsetenv("CSM_LOG_LEVEL")
		}
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	os.Stderr = w
	_ = os.Setenv("CSM_LOG_FORMAT", "text")
	_ = os.Setenv("CSM_LOG_LEVEL", "warn")
	csmlog.Init()
	wClosed := false
	restored := false
	defer func() {
		if !wClosed {
			_ = w.Close()
		}
		if !restored {
			os.Stderr = origStderr
			restoreEnv()
			csmlog.Init()
		}
	}()

	fn()

	if closeErr := w.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	wClosed = true
	os.Stderr = origStderr
	restoreEnv()
	csmlog.Init()
	restored = true

	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// --- httpClient helper ------------------------------------------------

func TestHttpClientTimeoutApplied(t *testing.T) {
	c := httpClient(3 * time.Second)
	if c.Timeout != 3*time.Second {
		t.Errorf("Timeout = %v, want 3s", c.Timeout)
	}
}

// --- Finding tenant fields --------------------------------------------

func TestFinding_TenantFieldsRoundTripJSON(t *testing.T) {
	f := Finding{
		Check:    "test",
		Severity: High,
		TenantID: "tenant-abc",
		Domain:   "example.com",
		Mailbox:  "alice@example.com",
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"tenant_id":"tenant-abc"`) {
		t.Fatalf("expected tenant_id in JSON, got %s", b)
	}
	var got Finding
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.TenantID != "tenant-abc" || got.Domain != "example.com" || got.Mailbox != "alice@example.com" {
		t.Fatalf("round trip lost fields: %+v", got)
	}
}

func TestFinding_TenantFieldsAreOmitemptyWhenZero(t *testing.T) {
	f := Finding{Check: "test", Severity: High}
	b, _ := json.Marshal(f)
	for _, k := range []string{"tenant_id", "domain", "mailbox"} {
		if strings.Contains(string(b), `"`+k+`"`) {
			t.Fatalf("expected %s omitted when empty, got %s", k, b)
		}
	}
}

func TestAlertDispatchFailuresMetricIsRegistered(t *testing.T) {
	var buf bytes.Buffer
	if err := metrics.WriteOpenMetrics(&buf); err != nil {
		t.Fatalf("WriteOpenMetrics: %v", err)
	}
	if !strings.Contains(buf.String(), alertDispatchFailuresMetric) {
		t.Fatalf("metric %s was not exported", alertDispatchFailuresMetric)
	}
}

func TestDispatchEmailErrorRecordsFailureMetric(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir(), Hostname: "host"}
	cfg.Alerts.MaxPerHour = 10
	cfg.Alerts.Email.Enabled = true
	cfg.Alerts.Email.From = "csm@example.com"
	cfg.Alerts.Email.SMTP = "127.0.0.1:1"

	before := alertDispatchFailures.Value()
	err := Dispatch(cfg, []Finding{{Check: "c", Message: "m", Severity: Critical, Timestamp: time.Now()}})
	if err == nil {
		t.Fatal("unreachable SMTP should produce a dispatch error")
	}
	if got := alertDispatchFailures.Value() - before; got != 1 {
		t.Fatalf("counter delta = %g, want 1", got)
	}
}

func TestFormatDispatchErrorsDoesNotRecordFailureMetric(t *testing.T) {
	if err := formatDispatchErrors(nil); err != nil {
		t.Fatalf("no errors should produce nil, got %v", err)
	}
	before := alertDispatchFailures.Value()

	errs := []error{
		fmt.Errorf("smtp down"),
		fmt.Errorf("webhook 500"),
	}
	for i := 0; i < 2; i++ {
		if err := formatDispatchErrors(errs); err == nil {
			t.Fatal("errors should produce a non-nil error")
		}
	}
	if got := alertDispatchFailures.Value() - before; got != 0 {
		t.Fatalf("counter delta from formatting = %g, want 0", got)
	}
}
