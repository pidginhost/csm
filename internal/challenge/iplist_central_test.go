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

func TestConcurrentLocalRoutesKeepOneTimeout(t *testing.T) {
	const ip = "192.0.2.46"
	list := NewIPList(filepath.Join(t.TempDir(), "challenge.txt"))
	list.AddCentral(ip, "central-intel", time.Hour)
	type result struct {
		id     string
		routed bool
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for _, id := range []string{"first", "second"} {
		go func() {
			<-start
			done <- result{id, list.RouteLocal(ip, "local", -time.Second, id, "wp_login_bruteforce", admission.Evidence{}, nil, false)}
		}()
	}
	close(start)
	a, b := <-done, <-done
	if a.routed == b.routed {
		t.Fatalf("local route results = %+v, %+v, want exactly one accepted", a, b)
	}
	if !a.routed {
		a = b
	}
	if list.AddCentral(ip, "central refresh", time.Hour) {
		t.Fatal("central refresh replaced the pending timeout")
	}
	if expired := list.ExpiredEntries(); len(expired) != 1 || expired[0].FindingID != a.id {
		t.Fatalf("expired = %+v, want the accepted finding %s", expired, a.id)
	}
}

func TestNonEscalatingLocalChallengeKeepsOwnership(t *testing.T) {
	const ip = "198.51.100.45"
	list := NewIPList(filepath.Join(t.TempDir(), "challenge.txt"))
	list.AddCentral(ip, "central-intel", time.Hour)
	list.AddNonEscalating(ip, "forwarded client", -time.Second)
	if list.AddCentral(ip, "central refresh", time.Hour) || !list.ContainsLocal(ip) {
		t.Fatal("an expired non-escalating local entry lost ownership")
	}
	if expired := list.ExpiredEntries(); len(expired) != 0 || list.Contains(ip) {
		t.Fatalf("expired = %+v, want removal without a block", expired)
	}
}

// A listing that never ends in a block must not shelter the address from
// one that does.
func TestEscalatingRouteReplacesNonEscalatingListing(t *testing.T) {
	const ip = "203.0.113.47"
	list := NewIPList(filepath.Join(t.TempDir(), "challenge.txt"))
	route := func(id string, nonEscalating bool) bool {
		return list.RouteLocal(ip, id, time.Hour, id, "admin_panel_bruteforce", admission.Evidence{}, nil, nonEscalating)
	}
	for _, step := range []struct {
		id            string
		nonEscalating bool
		want          bool
	}{
		{"forwarded", true, true},
		{"forwarded again", true, false},
		{"direct", false, true},
		{"direct again", false, false},
		{"forwarded later", true, false},
	} {
		if got := route(step.id, step.nonEscalating); got != step.want {
			t.Fatalf("route %q = %v, want %v", step.id, got, step.want)
		}
	}
	expireAll(list)
	if expired := list.ExpiredEntries(); len(expired) != 1 || expired[0].FindingID != "direct" {
		t.Fatalf("expired = %+v, want only the first direct finding", expired)
	}
}
