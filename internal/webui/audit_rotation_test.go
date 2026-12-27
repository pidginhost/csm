package webui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readUIAuditLog is loadUIAuditLog for tests that expect a readable log.
func readUIAuditLog(statePath string, limit int) []UIAuditEntry {
	entries, _ := loadUIAuditLog(statePath, limit)
	return entries
}

func auditPageReply(t *testing.T, s *Server) (targets []string, truncated bool) {
	t.Helper()
	w := httptest.NewRecorder()
	s.apiUIAudit(w, httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("audit: %d %s", w.Code, w.Body.String())
	}
	var reply struct {
		Items     []UIAuditEntry
		Truncated bool
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	for _, e := range reply.Items {
		targets = append(targets, e.Target)
	}
	return targets, reply.Truncated
}

// Rotation starts a new file. The page, search and incident timeline go on
// into the rotated one, so the older entries do not vanish.
func TestAuditLogReadsPastRotation(t *testing.T) {
	s := newTestServer(t, "tok")
	path := filepath.Join(s.cfg.StatePath, uiAuditFile)
	add := func(target string) {
		if err := appendUIAudit(s.cfg.StatePath, UIAuditEntry{Timestamp: time.Now(), Action: "block_ip", Target: target}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 50 {
		add(fmt.Sprintf("192.0.2.%d", i))
	}
	// Blank lines are skipped, so they only make the file due for rotation.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString(strings.Repeat("\n", maxUIAuditSize)); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	add("198.51.100.1")
	add("198.51.100.2")
	if _, err = os.Stat(path + ".1"); err != nil {
		t.Fatal("the log was not rotated:", err)
	}

	targets, truncated := auditPageReply(t, s)
	if len(targets) != 52 || truncated || targets[0] != "198.51.100.2" || targets[1] != "198.51.100.1" || targets[2] != "192.0.2.49" || targets[51] != "192.0.2.0" {
		t.Errorf("got %d entries, truncated %v: %v", len(targets), truncated, targets)
	}
	if got := s.searchAuditEntries("192.0.2.7", 10); len(got) != 1 {
		t.Errorf("search found %d older entries, want 1", len(got))
	}
	w := httptest.NewRecorder()
	s.apiIncident(w, httptest.NewRequest(http.MethodGet, "/api/v1/incident?ip=192.0.2.7", nil))
	if !strings.Contains(w.Body.String(), "block_ip: 192.0.2.7") {
		t.Errorf("incident timeline lacks the older action: %s", w.Body.String())
	}
	for range uiAuditPageLimit - 51 {
		add("203.0.113.1")
	}
	if targets, truncated = auditPageReply(t, s); len(targets) != uiAuditPageLimit || !truncated {
		t.Errorf("got %d entries, truncated %v, want the newest %d and truncated", len(targets), truncated, uiAuditPageLimit)
	}
}

// Only a missing file is an empty log.
func TestUnreadableAuditLogIsReported(t *testing.T) {
	for _, name := range []string{uiAuditFile, uiAuditFile + ".1"} {
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t, "tok")
			if targets, _ := auditPageReply(t, s); len(targets) != 0 {
				t.Fatalf("entries before the first action: %v", targets)
			}
			// A directory opens but cannot be read, also for root.
			if err := os.Mkdir(filepath.Join(s.cfg.StatePath, name), 0o700); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.apiUIAudit(w, httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil))
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "audit log") {
				t.Errorf("audit: %d %s, want a 500 that names the audit log", w.Code, w.Body.String())
			}
			// The rest of the timeline is still worth showing, as incomplete.
			w = httptest.NewRecorder()
			s.apiIncident(w, httptest.NewRequest(http.MethodGet, "/api/v1/incident?ip=192.0.2.7", nil))
			if w.Code != http.StatusOK || w.Header().Get("X-CSM-Truncated") != "1" {
				t.Errorf("incident timeline: %d, truncated %q", w.Code, w.Header().Get("X-CSM-Truncated"))
			}
		})
	}
}
