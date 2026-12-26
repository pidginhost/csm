package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A restart request replaces a queued stop, so a rollback retry that fires
// during shutdown would start CSM again after `systemctl stop`.
func TestRollbackRestartStopsAtShutdown(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\necho \"$@\" >> '"+calls+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	d := &Daemon{stopCh: make(chan struct{})}
	if err := d.restartForRollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(d.stopCh)
	if err := d.restartForRollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "restart csm.service\n" {
		t.Errorf("systemctl calls = %q, want one restart before the shutdown", got)
	}
}
