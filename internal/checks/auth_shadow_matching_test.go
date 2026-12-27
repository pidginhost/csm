package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInfraShadowRemovedAccount(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	for _, account := range []string{"alice", "bob"} {
		t.Run(account, func(t *testing.T) {
			h := newTrackedHost(t)
			h.cfg.InfraIPs = []string{"192.0.2.5/32"}
			h.write(shadowPath, "root:x:1\nalice:x:1\nbob:x:1\n")
			h.scan(CheckShadowChanges)
			h.write(shadowPath, "root:x:1\nbob:x:1\n")
			h.write(whmAPILogPath, strings.Replace(shadowTokenLine(h.stamp, "user="+account), "suspendacct", "removeacct", 1))
			got := h.scan(CheckShadowChanges)
			if account == "alice" && len(got) != 0 || account == "bob" && (len(got) != 1 || !strings.Contains(got[0].Details, "alice")) {
				t.Errorf("request for %s, findings %v", account, got)
			}
			if _, ok := h.st.GetRaw("_shadow_user:alice"); ok {
				t.Error("removed account still in baseline")
			}
		})
	}
}

func TestInfraShadowSeparateNamedRequests(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	h.cfg.InfraIPs = []string{"192.0.2.5/32"}
	h.stamp = time.Now().Add(-2 * time.Minute)
	h.write(shadowPath, "root:x:1\nalice:x:1\n")
	h.scan(CheckShadowChanges)
	h.write(shadowPath, "root:x:1\nalice:!:1\n")
	h.write(whmAPILogPath, shadowTokenLine(h.stamp, "user=alice")+strings.Replace(shadowTokenLine(h.stamp.Add(time.Second), "user=alice"), "suspendacct", "unsuspendacct", 1))
	if got := h.scan(CheckShadowChanges); len(got) != 0 {
		t.Fatalf("first change: %v", got)
	}
	h.write(shadowPath, "root:x:1\nalice:x:1\n")
	if got := h.scan(CheckShadowChanges); len(got) != 0 {
		t.Fatalf("second change: %v", got)
	}
}

func TestInfraShadowAmbiguousAccount(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	for _, query := range []string{"user=alice&user=bob", "user=alice&reason=%", "user=alice&username=bob"} {
		h := newTrackedHost(t)
		h.cfg.InfraIPs = []string{"192.0.2.5/32"}
		h.write(shadowPath, "root:x:1\nalice:x:1\nbob:x:1\ncarol:x:1\n")
		h.scan(CheckShadowChanges)
		h.write(shadowPath, "root:x:1\nalice:x:1\nbob:x:1\ncarol:!:1\n")
		h.write(whmAPILogPath, shadowTokenLine(h.stamp, query))
		if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "shadow_change" {
			t.Errorf("ambiguous request %q explained another account: %v", query, got)
		}
	}
}

func TestInfraShadowLateSessionAfterAPI(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	for _, query := range []string{"user=alice", "api.version=1"} {
		h := newTrackedHost(t)
		h.cfg.InfraIPs = []string{"192.0.2.5/32"}
		h.stamp = time.Now().Add(-2 * time.Minute)
		h.write(shadowPath, "root:x:1\nalice:x:1\n")
		h.scan(CheckShadowChanges)
		h.write(shadowPath, "root:x:1\nalice:y:1\n")
		at := h.stamp
		h.write(whmAPILogPath, strings.Replace(shadowTokenLine(at, query), "suspendacct", "passwd", 1))
		if got := h.scan(CheckShadowChanges); len(got) != 0 {
			t.Fatalf("first change: %v", got)
		}
		h.write(sessionLogPath, "["+at.Add(time.Second).Format("2006-01-02 15:04:05 -0700")+"] info [xml-api] 192.0.2.5 PURGE alice:t1 password_change\n")
		h.write(shadowPath, "root:x:1\nalice:z:1\n")
		if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "shadow_change" {
			t.Errorf("late session line explained a second change: %v", got)
		}
	}
}

func TestInfraShadowNewRecordAfterLook(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	for _, rotate := range []bool{false, true} {
		h := newTrackedHost(t)
		h.cfg.InfraIPs = []string{"192.0.2.5/32"}
		h.write(shadowPath, "root:x:1\nalice:x:1\n")
		line := shadowTokenLine(h.stamp, "user=alice")
		if rotate {
			h.write(whmAPILogPath, strings.Repeat("old log record\n", 50))
		} else {
			h.write(whmAPILogPath, line[:len(line)/2])
		}
		h.scan(CheckShadowChanges)
		if rotate {
			path := filepath.Join(h.root, whmAPILogPath)
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
		}
		h.write(whmAPILogPath, line)
		h.write(shadowPath, "root:x:1\nalice:!:1\n")
		if got := h.scan(CheckShadowChanges); len(got) != 0 {
			t.Errorf("rotated %v, new request already expired: %v", rotate, got)
		}
	}
}

func TestInfraShadowUnusableSessionLog(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	h.cfg.InfraIPs = []string{"192.0.2.5/32"}
	h.write(shadowPath, "root:x:1\nalice:x:1\n")
	h.scan(CheckShadowChanges)
	if err := os.MkdirAll(filepath.Join(h.root, sessionLogPath), 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(shadowPath, "root:x:1\nalice:!:1\n")
	h.write(whmAPILogPath, shadowTokenLine(h.stamp, "user=alice"))
	if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "shadow_change" {
		t.Errorf("partial read treated as complete: %v", got)
	}
}

func TestInfraShadowOldDeletedAccount(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	h.cfg.InfraIPs = []string{"192.0.2.5/32"}
	h.write(shadowPath, "root:x:1\nalice:x:1\n")
	h.scan(CheckShadowChanges)
	// Earlier versions kept individual entries after the account was gone.
	h.st.SetRaw("_shadow_user:bob", hashBytes([]byte("x")))
	h.write(shadowPath, "root:x:1\nalice:!:1\n")
	h.write(whmAPILogPath, shadowTokenLine(h.stamp, "user=alice"))
	if got := h.scan(CheckShadowChanges); len(got) != 0 {
		t.Errorf("old deletion counted as a new change: %v", got)
	}
}

func TestInfraShadowSessionBeforeFileWrite(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	h.cfg.InfraIPs = []string{"192.0.2.5/32"}
	h.stamp = time.Now().Add(-2 * time.Minute)
	h.write(shadowPath, "root:x:1\nalice:x:1\nbob:x:1\n")
	h.scan(CheckShadowChanges)
	h.write(shadowPath, "root:x:1\nalice:y:1\nbob:x:1\n")
	at := h.stamp
	h.write(sessionLogPath, "["+at.Add(-time.Second).Format("2006-01-02 15:04:05 -0700")+"] info [xml-api] 192.0.2.5 PURGE alice:t1 password_change\n")
	if got := h.scan(CheckShadowChanges); len(got) != 0 {
		t.Fatalf("first change: %v", got)
	}
	h.write(whmAPILogPath, strings.Replace(shadowTokenLine(at.Add(time.Second), "api.version=1"), "suspendacct", "passwd", 1))
	h.write(shadowPath, "root:x:1\nalice:y:1\nbob:y:1\n")
	if got := h.scan(CheckShadowChanges); len(got) != 1 || got[0].Check != "shadow_change" {
		t.Errorf("one request explained two changes: %v", got)
	}
}
