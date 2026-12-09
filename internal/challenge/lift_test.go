package challenge

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type delayedRevokeGate struct {
	fakeGate
	started chan struct{}
	resume  chan struct{}
	open    atomic.Bool
}

func (g *delayedRevokeGate) Allow(string, time.Duration) error {
	g.open.Store(true)
	return nil
}

func (g *delayedRevokeGate) Revoke(string) error {
	close(g.started)
	<-g.resume
	g.open.Store(false)
	return nil
}

func TestLiftCentralKeepsGateForConcurrentLocalAdd(t *testing.T) {
	const ip = "192.0.2.40"
	l := NewIPList(filepath.Join(t.TempDir(), "challenge.txt"))
	gate := &delayedRevokeGate{started: make(chan struct{}), resume: make(chan struct{})}
	l.SetPortGate(gate)
	l.AddCentral(ip, "central", time.Hour)
	lifted := make(chan bool, 1)
	go func() { lifted <- l.LiftCentral(ip) }()
	select {
	case <-gate.started:
	case result := <-lifted:
		t.Fatalf("LiftCentral returned %t without revoking the gate", result)
	}

	added := make(chan struct{})
	go func() {
		l.Add(ip, "local", time.Hour)
		close(added)
	}()
	// Give the add a chance to finish while the older revoke is stalled.
	select {
	case <-added:
	case <-time.After(100 * time.Millisecond):
	}
	close(gate.resume)
	<-added
	if !<-lifted || !l.ContainsLocal(ip) || !gate.open.Load() {
		t.Fatal("local challenge lost its port gate after a central lift")
	}
	expireAll(l)
	if expired := l.ExpiredEntries(); len(expired) != 1 || expired[0].IP != ip || expired[0].Reason != "local" {
		t.Fatalf("expected the replacement local challenge to escalate, got %+v", expired)
	}
}

func TestLiftCentralReloadsOnlyForRemovedAddress(t *testing.T) {
	const ip = "192.0.2.41"
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "challenge.txt"))
	path := filepath.Join(dir, "nginx.map")
	var maps []string
	l.SetNginxMap(path, func() error {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		maps = append(maps, string(data))
		return nil
	})
	l.AddCentral(ip, "central", time.Hour)
	before := len(maps)
	if before == 0 || !strings.Contains(maps[before-1], ip+" 1;\n") {
		t.Fatal("nginx did not load the challenged address")
	}
	if l.LiftCentral("::ffff:192.0.2.41%eth0") {
		t.Fatal("zoned input lifted an unzoned challenge")
	}
	if !l.LiftCentral("::ffff:192.0.2.41") || l.LiftCentral(ip) {
		t.Fatal("expected exactly one lift for the mapped address")
	}
	if len(maps) != before+1 || strings.Contains(maps[before], ip) {
		t.Fatal("nginx did not reload exactly once with the address removed")
	}
}

func TestLiftCentralPreservesLocalTimeoutDuringSweep(t *testing.T) {
	const ip = "2001:db8::42"
	l := NewIPList(filepath.Join(t.TempDir(), "challenge.txt"))
	l.AddCentral(ip, "central", time.Hour)
	l.AddWithFindingID(ip, "local", -time.Second, "local-finding")
	if l.LiftCentral(ip) {
		t.Fatal("central lift removed an expired local challenge before the sweep")
	}
	done := make(chan bool, 1)
	go func() { done <- l.LiftCentral(ip) }()
	expired := l.ExpiredEntries()
	if <-done || len(expired) != 1 || expired[0].IP != ip || expired[0].FindingID != "local-finding" {
		t.Fatalf("local timeout lost during central lift: %+v", expired)
	}
}
