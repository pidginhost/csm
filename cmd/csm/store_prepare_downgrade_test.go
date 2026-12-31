package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/health"
	csmstore "github.com/pidginhost/csm/internal/store"
)

func rowsOfOlderVersion(name string) []byte {
	return []byte(`{"blocked":[{"ip":"192.0.2.60","reason":"` + name + `","blocked_at":"2024-01-02T12:00:00Z","expires_at":"0001-01-01T00:00:00Z"}]}`)
}

func TestPrepareDowngradeHelpExplainsRecovery(t *testing.T) {
	help := strings.Join(strings.Fields(captureStderr(t, printStorePrepareDowngradeUsage)), " ")
	for _, guidance := range []string{"clock", "exit 0", "damaged or missing", "changes may be missing", "exit 1"} {
		if !strings.Contains(help, guidance) {
			t.Errorf("downgrade help omits %q", guidance)
		}
	}
}

func TestPrepareDowngrade(t *testing.T) {
	const copyFile, database = "firewall/state.json", "firewall/firewall.db"
	for _, tc := range []struct {
		name, want string
		// wantErr is part of the refusal, wantRows what an older version reads.
		wantErr, wantRows string
		change            func(t *testing.T, dir string)
	}{
		{name: "current", want: "current", wantRows: "saved"},
		{name: "copy is missing", want: "current", wantRows: "saved", change: func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, copyFile)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "an older version wrote newer rows", want: "current", wantRows: "newer", change: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, copyFile), rowsOfOlderVersion("newer"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "damaged database", want: "damaged", wantRows: "saved", change: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, database), make([]byte, 8192), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "damaged database and copy", wantErr: "damaged", change: func(t *testing.T, dir string) {
			for _, name := range []string{database, copyFile} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{name: "a directory in place of the clock", want: "current", wantRows: "saved", change: func(t *testing.T, dir string) {
			lease := filepath.Join(dir, "firewall/lease.json")
			if err := os.Remove(lease); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(lease, "in the way"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			settledRestoreHost(t, dir, restoreLedgerT0, "saved")
			if tc.change != nil {
				tc.change(t, dir)
			}
			note, err := runStorePrepareDowngrade(dir)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("answer = %q, %v", note, err)
				}
				return
			}
			if err != nil || !strings.Contains(note, tc.want) {
				t.Fatalf("answer = %q, %v; want %q", note, err, tc.want)
			}
			if _, rows := readRestoreState(t, dir); string(rows) != tc.wantRows {
				t.Fatalf("an older version reads %q, want %q", rows, tc.wantRows)
			}
			data, err := os.ReadFile(filepath.Join(dir, "firewall/lease.json"))
			if err != nil {
				t.Fatal(err)
			}
			if clock, _, err := firewall.DecodeLeaseFile(data); err != nil || clock.BootID != "saved" {
				t.Fatalf("an older version reads the clock %+v, %v", clock, err)
			}
		})
	}
}

// A host that never ran a version with the database has nothing to check, and
// gets nothing it would have to clean up.
func TestPrepareDowngradeWithoutADatabase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "firewall", "state.json")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	want := rowsOfOlderVersion("old")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if note, err := runStorePrepareDowngrade(dir); err != nil || !strings.Contains(note, "no firewall database") {
		t.Fatalf("answer = %q, %v", note, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Fatalf("created %v, %v", entries, err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("rows changed: %q, %v", got, err)
	}
	missing := filepath.Join(dir, "missing")
	if _, err := runStorePrepareDowngrade(missing); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("created a state directory: %v", err)
	}
}

func TestPrepareDowngradeRefusesARunningDaemon(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	settledRestoreHost(t, dir, restoreLedgerT0, "saved")
	saved := controlSocketPath
	controlSocketPath = filepath.Join(t.TempDir(), "control.sock")
	t.Cleanup(func() { controlSocketPath = saved })
	listener, err := net.Listen("unix", controlSocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if _, err := runStorePrepareDowngrade(dir); err == nil || !strings.Contains(err.Error(), "daemon") {
		t.Fatalf("answer = %v", err)
	}
}

// The deploy scripts compare this token to decide whether a check is needed,
// so it has to name the format this version writes.
func TestCapabilitiesNameTheFirewallFormat(t *testing.T) {
	dir := t.TempDir()
	db, _, err := csmstore.OpenFirewall(dir, func() (time.Time, error) { return time.Time{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, token := range health.Capabilities() {
		if strings.HasPrefix(token, "firewall.db.v") {
			found++
			if token != csmstore.FirewallFormatToken {
				t.Errorf("capability %s, want %s", token, csmstore.FirewallFormatToken)
			}
		}
	}
	if found != 1 {
		t.Fatalf("%d tokens name a firewall database format", found)
	}
}

func TestPrepareDowngradeRejectsDanglingStateLink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	if err := os.Symlink(filepath.Join(dir, "missing"), path); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{path, path + "/", filepath.Join(path, "state")} {
		if note, err := runStorePrepareDowngrade(dir); err == nil {
			t.Errorf("unreachable state path %s approved: %s", dir, note)
		}
	}
}
