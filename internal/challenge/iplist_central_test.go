package challenge

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// expireAll ends every listed challenge now, as the clock would.
func expireAll(l *IPList) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, e := range l.ips {
		e.ExpiresAt = time.Now().Add(-time.Second)
		l.ips[ip] = e
	}
}

func TestIPListAddCentralKeepsLocalChallenge(t *testing.T) {
	l := NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	const ip = "203.0.113.40"
	l.AddWithRoot(ip, "local brute force", time.Hour, "finding-local", "wp_login_bruteforce", admission.Evidence{}, nil)
	if l.AddCentral(ip, "central-intel", 6*time.Hour) {
		t.Fatal("a central challenge replaced a local one")
	}
	if l.CentralOnly(ip) {
		t.Fatal("the local challenge became central-only")
	}
	expireAll(l)
	expired := l.ExpiredEntries()
	if len(expired) != 1 || expired[0].IP != ip || expired[0].FindingID != "finding-local" || expired[0].Check != "wp_login_bruteforce" {
		t.Fatalf("the local challenge lost its timeout block: %+v", expired)
	}
}

func TestIPListAddCentralLeavesExpiredLocalToEscalate(t *testing.T) {
	l := NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	const ip = "203.0.113.41"
	l.AddWithFindingID(ip, "local brute force", -time.Second, "finding-local")
	if l.AddCentral(ip, "central-intel", 6*time.Hour) {
		t.Fatal("a central challenge replaced an expired local one before its sweep")
	}
	expired := l.ExpiredEntries()
	if len(expired) != 1 || expired[0].IP != ip || expired[0].FindingID != "finding-local" {
		t.Fatalf("the expired local challenge did not escalate: %+v", expired)
	}
}

func TestIPListLocalAddReplacesCentral(t *testing.T) {
	l := NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	const ip = "203.0.113.42"
	if !l.AddCentral(ip, "central-intel", 6*time.Hour) {
		t.Fatal("central challenge not written")
	}
	if !l.CentralOnly(ip) {
		t.Fatal("central challenge not marked central-only")
	}
	l.Add(ip, "local brute force", time.Hour)
	if l.CentralOnly(ip) {
		t.Fatal("a local challenge left the entry central-only")
	}
	expireAll(l)
	if expired := l.ExpiredEntries(); len(expired) != 1 || expired[0].IP != ip {
		t.Fatalf("the local challenge did not escalate: %+v", expired)
	}
}

func TestIPListAddCentralRefreshesCentral(t *testing.T) {
	l := NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	const ip = "203.0.113.43"
	if !l.AddCentral(ip, "central-intel", time.Minute) {
		t.Fatal("central challenge not written")
	}
	if !l.AddCentral(ip, "central-intel", 6*time.Hour) {
		t.Fatal("central challenge not refreshed")
	}
	l.mu.Lock()
	left := time.Until(l.ips[ip].ExpiresAt)
	l.mu.Unlock()
	if left < 5*time.Hour {
		t.Fatalf("refresh kept the old expiry: %s left", left)
	}
	if !l.CentralOnly(ip) {
		t.Fatal("refresh lost the central mark")
	}
	expireAll(l)
	if expired := l.ExpiredEntries(); len(expired) != 0 {
		t.Fatalf("a central-only challenge escalated: %+v", expired)
	}
	if l.Contains(ip) {
		t.Fatal("expired central challenge was not swept")
	}
}
