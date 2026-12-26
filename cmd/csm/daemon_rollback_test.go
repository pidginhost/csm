package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// A daemon that refuses its config never reaches the rollback recovery inside
// Run, so the refused start itself has to settle an overdue rollback.
func TestRefusedDaemonStartRestoresOverdueFirewallRollback(t *testing.T) {
	if os.Getenv("CSM_REFUSED_START_TEST") == "1" {
		os.Args = []string{"csm", "daemon", "--config", os.Getenv("CSM_REFUSED_START_CONFIG"), "--config-dir", os.Getenv("CSM_REFUSED_START_CONFD")}
		runDaemon()
		os.Exit(0)
	}
	for _, tc := range []struct {
		name     string
		expires  time.Duration
		restored bool
	}{
		{"deadline passed", -time.Minute, true},
		{"window still open", 10 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state")
			cfgPath := filepath.Join(dir, "csm.yaml")
			confDir := filepath.Join(dir, "conf.d")
			if err := os.Mkdir(confDir, 0o700); err != nil {
				t.Fatal(err)
			}
			rest := "state_path: " + statePath + "\nalerts:\n  audit_log:\n    file:\n      path: " + filepath.Join(dir, "audit.jsonl") + "\n"
			previous := "hostname: t.example.com\n" + rest
			refused := "hostname: SET_HOSTNAME_HERE\n" + rest
			if err := os.WriteFile(cfgPath, []byte(refused), 0o600); err != nil {
				t.Fatal(err)
			}
			db, err := store.Open(statePath)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			saveErr := db.SaveFirewallRollback(store.FirewallRollback{
				PrevYAML: []byte(previous), AppliedAt: now.Add(-20 * time.Minute), ExpiresAt: now.Add(tc.expires),
			})
			if closeErr := db.Close(); closeErr != nil || saveErr != nil {
				t.Fatal(saveErr, closeErr)
			}

			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRefusedDaemonStartRestoresOverdueFirewallRollback$")
			cmd.Env = append(os.Environ(), "CSM_REFUSED_START_TEST=1", "CSM_REFUSED_START_CONFIG="+cfgPath, "CSM_REFUSED_START_CONFD="+confDir)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), "startup aborted due to config errors") {
				t.Fatalf("refused start: err=%v output=%s", err, out)
			}

			want := refused
			if tc.restored {
				want = previous
			}
			if got, readErr := os.ReadFile(cfgPath); readErr != nil || string(got) != want {
				t.Fatalf("csm.yaml = %q err=%v, want %q; output=%s", got, readErr, want, out)
			}
			db, err = store.Open(statePath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			if _, pending := db.GetFirewallRollback(); pending == tc.restored {
				t.Fatalf("rollback pending = %v after restored = %v", pending, tc.restored)
			}
		})
	}
}

// A state directory without a database has no rollback, and creating one
// would stop the legacy state migration on the next start.
func TestRefusedDaemonStartLeavesFreshStateAlone(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state")
	if reverted, err := revertOverdueFirewallRollback(&config.Config{StatePath: statePath}); reverted || err != nil {
		t.Fatalf("reverted=%v err=%v", reverted, err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state directory was created: %v", err)
	}
}
