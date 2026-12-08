package webui

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/session"
)

func TestRevokeCredentialSessionsRevokesOnlyThatName(t *testing.T) {
	s := newTestServer(t, "tok-0123456789abcdef")
	now := time.Now()
	for _, name := range []string{"ops", "other", "ops"} {
		if _, _, err := s.sessions.Create(name, session.Hash(name+"-credential"), "", "192.0.2.10", "test", now); err != nil {
			t.Fatal(err)
		}
	}

	n, err := s.RevokeCredentialSessions("ops", "mfa_enroll")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("revoked %d sessions, want 2", n)
	}
	left, err := s.sessions.List(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0].Name != "other" {
		t.Fatalf("sessions left = %+v, want only other", left)
	}

	e := requireAudit(t, s, "mfa_enroll", "ops")
	if e.Actor != "root" || e.Via != "cli" || e.SourceIP != "" {
		t.Fatalf("audit entry = %+v, want actor root via cli and no source", e)
	}
	if e.Details != "sessions_revoked=2" {
		t.Fatalf("audit details = %q", e.Details)
	}
}

func TestAppendCLIAuditWritesRootEntry(t *testing.T) {
	dir := t.TempDir()
	if err := AppendCLIAudit(dir, "mfa_remove", "ops"); err != nil {
		t.Fatal(err)
	}
	entries := readUIAuditLog(dir, 0)
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want one", entries)
	}
	e := entries[0]
	if e.Action != "mfa_remove" || e.Target != "ops" || e.Actor != "root" || e.Via != "cli" || e.SourceIP != "" || e.Details != "sessions_revoked=0" || e.Timestamp.IsZero() {
		t.Fatalf("entry = %+v", e)
	}
}
