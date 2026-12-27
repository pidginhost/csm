package webui

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/emailav"
)

// The daemon falls back to a discovered clamd socket when the configured one is
// not answering, so mail on such a host is genuinely being scanned. This
// endpoint used to probe the configured path regardless, so the Email Security
// page reported "ClamAV: Unavailable" and an AV degraded badge over a working
// scanner -- the one reading an operator is most likely to act on.
func TestAPIEmailAVStatusFollowsTheResolvedSocket(t *testing.T) {
	const discovered = "/run/clamav/clamd.sock"

	previousResolve, previousProbe := resolveClamdSocket, clamdSocketAvailable
	resolveClamdSocket = func(configured string) (string, bool) {
		if configured == "/var/clamd" {
			return discovered, true
		}
		return configured, false
	}
	clamdSocketAvailable = func(path string) bool { return path == discovered }
	t.Cleanup(func() { resolveClamdSocket, clamdSocketAvailable = previousResolve, previousProbe })

	s := newTestServer(t, "tok")
	s.cfg.EmailAV.Enabled = true
	s.cfg.EmailAV.ClamdSocket = "/var/clamd"

	w := httptest.NewRecorder()
	s.apiEmailAVStatus(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}

	var resp emailAVStatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if !resp.ClamdAvailable {
		t.Error("clamd_available = false while the daemon is scanning through the discovered socket")
	}
	if resp.ClamdSocket != discovered {
		t.Errorf("clamd_socket = %q, want the socket actually in use %q", resp.ClamdSocket, discovered)
	}
}

// A configured socket that answers is reported as-is, with no discovery.
func TestAPIEmailAVStatusKeepsAWorkingConfiguredSocket(t *testing.T) {
	const configured = "/var/run/clamd.scan/clamd.sock"

	previousResolve, previousProbe := resolveClamdSocket, clamdSocketAvailable
	resolveClamdSocket = func(path string) (string, bool) { return path, false }
	clamdSocketAvailable = func(path string) bool { return path == configured }
	t.Cleanup(func() { resolveClamdSocket, clamdSocketAvailable = previousResolve, previousProbe })

	s := newTestServer(t, "tok")
	s.cfg.EmailAV.Enabled = true
	s.cfg.EmailAV.ClamdSocket = configured

	w := httptest.NewRecorder()
	s.apiEmailAVStatus(w, httptest.NewRequest("GET", "/", nil))

	var resp emailAVStatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if !resp.ClamdAvailable || resp.ClamdSocket != configured {
		t.Errorf("available=%v socket=%q, want true and %q", resp.ClamdAvailable, resp.ClamdSocket, configured)
	}
}

// The scanner keeps the socket it trusted while that is down. The card asks the
// scanner, so it cannot call another socket available that mail never uses.
func TestAPIEmailAVStatusAsksTheRunningScanner(t *testing.T) {
	previousResolve, previousProbe := resolveClamdSocket, clamdSocketAvailable
	resolveClamdSocket = func(string) (string, bool) { return "/tmp/clamd.sock", false }
	clamdSocketAvailable = func(string) bool { return true }
	t.Cleanup(func() { resolveClamdSocket, clamdSocketAvailable = previousResolve, previousProbe })

	dir, err := os.MkdirTemp("", "clamd") // t.TempDir is too long for a socket path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	protected := filepath.Join(dir, "clamd.sock")
	s := newTestServer(t, "tok")
	s.cfg.EmailAV.Enabled = true
	s.SetEmailClamd(emailav.NewDiscoveringClamdScanner("/tmp/clamd.sock", func() string { return protected }))
	status := func() emailAVStatusResponse {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiEmailAVStatus(w, httptest.NewRequest("GET", "/", nil))
		var resp emailAVStatusResponse
		if jsonErr := json.Unmarshal(w.Body.Bytes(), &resp); jsonErr != nil {
			t.Fatalf("bad JSON: %v", jsonErr)
		}
		return resp
	}
	if resp := status(); resp.ClamdAvailable || resp.ClamdSocket != protected {
		t.Errorf("scanner down: available=%v socket=%q, want false and %q", resp.ClamdAvailable, resp.ClamdSocket, protected)
	}
	l, err := net.Listen("unix", protected)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if resp := status(); !resp.ClamdAvailable || resp.ClamdSocket != protected {
		t.Errorf("scanner up: available=%v socket=%q, want true and %q", resp.ClamdAvailable, resp.ClamdSocket, protected)
	}
}
