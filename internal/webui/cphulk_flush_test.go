package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
)

// hangingWhmapi1 puts a whmapi1 on PATH that records its arguments and then
// waits until the test releases it.
func hangingWhmapi1(t *testing.T) (marker string, release func()) {
	t.Helper()
	binDir := t.TempDir()
	marker = filepath.Join(binDir, "args")
	gate := filepath.Join(binDir, "gate")
	script := "#!/bin/sh\nprintf '%s ' \"$@\" >> '" + marker + "'\nprintf '\\n' >> '" + marker + "'\nwhile [ ! -e '" + gate + "' ]; do sleep 0.05; done\n"
	if err := os.WriteFile(filepath.Join(binDir, "whmapi1"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	release = func() { _ = os.WriteFile(gate, nil, 0o600) }
	t.Cleanup(release)
	return marker, release
}

// A slow whmapi1 may delay the request that needs it, never the other
// operator actions.
func TestCphulkFlushDoesNotHoldTheActionLock(t *testing.T) {
	const a, b = "203.0.113.5", "203.0.113.6"
	block := func(t *testing.T, s *Server) string {
		w := httptest.NewRecorder()
		s.apiThreatBulkAction(w, bearerRequest("POST", "/", []byte(`{"ips":["`+a+`","`+b+`"],"action":"block"}`)))
		token, _ := decodeBody(t, w)["undo_token"].(string)
		if token == "" {
			t.Fatalf("no undo token: %s", w.Body.String())
		}
		return token
	}
	for _, tc := range []struct {
		name string
		want string
		run  func(t *testing.T, s *Server) func() int
	}{
		{"unblock", "ip=" + a + " ", func(_ *testing.T, s *Server) func() int {
			return func() int { return postJSON(s.apiUnblockIP, `{"ip":"`+a+`"}`).Code }
		}},
		{"unban", "ip=" + a + " ", func(_ *testing.T, s *Server) func() int {
			s.blocker = newFullBlocker()
			return func() int { return postJSON(s.apiFirewallUnban, `{"ip":"`+a+`"}`).Code }
		}},
		{"bulk unblock", "ip=" + a + " ip-1=" + b + " ", func(_ *testing.T, s *Server) func() int {
			return func() int { return postJSON(s.apiUnblockBulk, `{"ips":["`+a+`","`+b+`"]}`).Code }
		}},
		{"clear", "ip=" + a + " ", func(_ *testing.T, s *Server) func() int {
			return func() int { return postJSON(s.apiThreatClearIP, `{"ip":"`+a+`"}`).Code }
		}},
		{"whitelist", "ip=" + a + " ", func(_ *testing.T, s *Server) func() int {
			return func() int { return postJSON(s.apiThreatWhitelistIP, `{"ip":"`+a+`"}`).Code }
		}},
		{"temporary whitelist", "ip=" + a + " ", func(_ *testing.T, s *Server) func() int {
			return func() int { return postJSON(s.apiThreatTempWhitelistIP, `{"ip":"`+a+`"}`).Code }
		}},
		{"bulk whitelist", "ip=" + a + " ip-1=" + b + " ", func(_ *testing.T, s *Server) func() int {
			return func() int {
				return postJSON(s.apiThreatBulkAction, `{"ips":["`+a+`","`+b+`"],"action":"whitelist"}`).Code
			}
		}},
		{"undo of a block", "ip=" + a + " ip-1=" + b + " ", func(t *testing.T, s *Server) func() int {
			token := block(t, s)
			return func() int {
				w := httptest.NewRecorder()
				s.apiUndoRun(w, bearerRequest("POST", "/", []byte(`{"id":"`+token+`"}`)))
				return w.Code
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := threatTestServer(t)
			marker, release := hangingWhmapi1(t)
			action := tc.run(t, s)

			done := make(chan int, 1)
			go func() { done <- action() }()
			deadline := time.Now().Add(10 * time.Second)
			for {
				if data, _ := os.ReadFile(marker); len(data) > 0 && data[len(data)-1] == '\n' {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("whmapi1 never ran")
				}
				time.Sleep(5 * time.Millisecond)
			}
			free := blockop.ActionMutex().TryLock()
			if free {
				blockop.ActionMutex().Unlock()
			}
			release()
			if status := <-done; status != http.StatusOK {
				t.Fatalf("status = %d", status)
			}
			if !free {
				t.Fatal("other operator actions wait for whmapi1")
			}
			data, err := os.ReadFile(marker)
			if err != nil {
				t.Fatal(err)
			}
			if lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"); len(lines) != 1 || !strings.HasSuffix(lines[0], " "+tc.want) {
				t.Fatalf("whmapi1 calls = %q, want one with %q", lines, tc.want)
			}
		})
	}
}

func TestCphulkFlushStopsAHangingCommand(t *testing.T) {
	old := cphulkFlushTimeout
	cphulkFlushTimeout = 100 * time.Millisecond
	t.Cleanup(func() { cphulkFlushTimeout = old })
	hangingWhmapi1(t)

	done := make(chan error, 1)
	go func() { done <- flushCphulk("203.0.113.5") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a killed flush reported success")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("flush still waits for whmapi1")
	}
}
