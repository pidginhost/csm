package rollback

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/integrity"
)

func TestManualRevertRetriesBeforeOriginalDeadline(t *testing.T) {
	m, _, path, _ := newTestManager(t)
	if _, err := m.Apply([]byte("hostname: previous\n"), []byte("hostname: current\n"), MaxTimeout, "cli"); err != nil {
		t.Fatal(err)
	}
	restarted := make(chan struct{})
	m.restart = func(context.Context) error { close(restarted); return nil }
	m.configPath = filepath.Join(path, "missing")
	if err := m.Revert(t.Context()); err == nil {
		t.Fatal("restore succeeded with invalid path")
	}
	m.mu.Lock()
	m.configPath = path
	m.mu.Unlock()
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("failed manual revert postponed until original deadline")
	}
	if m.Status().Pending {
		t.Fatal("retry did not settle the window")
	}
}

func TestRestartReleasesLocksAndCannotReplaceNewRetry(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	apply := func() {
		if _, err := m.Apply([]byte("hostname: previous\n"), []byte("hostname: current\n"), time.Minute, "cli"); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	started, release := make(chan struct{}), make(chan struct{})
	calls := 0
	m.restart = func(context.Context) error {
		calls++
		if calls == 1 {
			close(started)
			<-release
			return nil
		}
		return errors.New("restart failure")
	}
	done := make(chan error, 1)
	go func() { done <- m.Revert(t.Context()) }()
	<-started
	writer := integrity.ConfigWriteMutex()
	if !writer.TryLock() {
		close(release)
		<-done
		t.Fatal("restart holds config writer lock")
	}
	writer.Unlock()
	if !m.mu.TryLock() {
		close(release)
		<-done
		t.Fatal("restart holds status lock")
	}
	m.mu.Unlock()
	apply()
	if err := m.Revert(t.Context()); err == nil {
		t.Error("missing restart failure")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.timer == nil || !m.restartDue {
		t.Fatal("older success cancelled the newer restart retry")
	}
	if m.timer != nil {
		m.timer.Stop()
	}
}

func TestTimerDoesNotWaitForWallClockToCatchUp(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	if _, err := m.Apply([]byte("hostname: previous\n"), []byte("hostname: current\n"), time.Minute, "cli"); err != nil {
		t.Fatal(err)
	}
	restarted := make(chan struct{})
	m.mu.Lock()
	m.restart = func(context.Context) error { close(restarted); return nil }
	m.now = func() time.Time { return time.Now().Add(-time.Hour) }
	m.armTimerLocked(time.Millisecond)
	m.mu.Unlock()
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("elapsed timer was extended by a clock setback")
	}
}

type failingClear struct{ rollbackStore }

func (failingClear) ClearFirewallRollback() error { return errors.New("clear failed") }

func TestFailedConfirmationKeepsDeadline(t *testing.T) {
	m, db, _, _ := newTestManager(t)
	if _, err := m.Apply([]byte("hostname: previous\n"), []byte("hostname: current\n"), time.Minute, "cli"); err != nil {
		t.Fatal(err)
	}
	m.db = failingClear{db}
	if err := m.Confirm(); err == nil {
		t.Fatal("failed clear reported success")
	}
	m.db = db
	if !m.Status().Pending || m.timer == nil {
		t.Fatal("failed confirmation disarmed the rollback")
	}
}

func TestOldRestartFailureCannotDisarmNewWindow(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	apply := func(name string) error {
		writer := integrity.ConfigWriteMutex()
		if !writer.TryLock() {
			t.Fatal("restart holds config writer lock")
		}
		defer writer.Unlock()
		_, err := m.Apply([]byte("hostname: previous\n"), []byte("hostname: "+name+"\n"), time.Minute, "cli")
		return err
	}
	if err := apply("first"); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("restart failure")
	m.restart = func(context.Context) error {
		if err := apply("second"); err != nil {
			t.Fatal(err)
		}
		return failure
	}
	if err := m.Revert(t.Context()); !errors.Is(err, failure) {
		t.Fatalf("revert returned %v", err)
	}
	if !m.Status().Pending || m.timer == nil || m.restartDue {
		t.Fatal("late failure replaced the new confirmation deadline")
	}
}
