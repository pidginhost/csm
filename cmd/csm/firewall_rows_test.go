//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// switchedState is a state directory with one block in the database. Its
// state.json is a copy of an earlier revision.
func switchedState(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	db, _, err := store.OpenFirewall(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := os.ReadFile(filepath.Join(dir, "firewall", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	revision, err := db.FirewallRevision()
	if err == nil {
		_, err = db.ReplaceFirewallState(revision, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.50", Reason: "saved"}}})
	}
	if err = errors.Join(err, db.Close(), os.WriteFile(filepath.Join(dir, "firewall", "state.json"), stale, 0o600)); err != nil {
		t.Fatal(err)
	}
	return dir
}

// holdDatabase locks the database as a running daemon does.
func holdDatabase(t *testing.T, dir string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, "firewall", store.FirewallJournalName), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
}

func stateReply(t *testing.T, r control.FirewallStateResult) func(control.Request) control.Response {
	return func(req control.Request) control.Response {
		if req.Cmd != control.CmdFirewallState {
			t.Errorf("asked %q", req.Cmd)
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Error(err)
		}
		return control.Response{OK: true, Result: raw}
	}
}

func TestReadFirewallRowsAsksTheDaemon(t *testing.T) {
	dir := switchedState(t)
	link := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	var live firewall.FirewallState
	for i := range 20000 {
		live.Blocked = append(live.Blocked, firewall.BlockedEntry{IP: fmt.Sprintf("2001:db8::%x", i), Reason: "live", Unverified: i%2 == 0})
	}
	live.Allowed, live.BlockedNet, live.PortAllowed = []firewall.AllowedEntry{}, []firewall.SubnetEntry{}, []firewall.PortAllowEntry{}
	defer fakeDaemon(t, stateReply(t, control.FirewallStateResult{StatePath: dir, State: live}))()
	for _, path := range []string{dir, link} {
		if rows, err := readFirewallRows(path); err != nil || !reflect.DeepEqual(rows, live) {
			t.Fatalf("%s: %d rows, %v", path, len(rows.Blocked), err)
		}
	}
	// The daemon's rows are not those of another state directory.
	if rows, err := readFirewallRows(switchedState(t)); err != nil || len(rows.Blocked) != 1 {
		t.Fatalf("another directory: %d rows, %v", len(rows.Blocked), err)
	}
}

func TestReadFirewallRowsOfAFreshHost(t *testing.T) {
	dir := t.TempDir()
	cleanup := fakeDaemon(t, stateReply(t, control.FirewallStateResult{StatePath: dir, Fresh: true}))
	if _, err := readFirewallRows(dir); !errors.Is(err, firewall.ErrStateUninitialized) {
		t.Fatalf("from the daemon: %v", err)
	}
	cleanup()
	if _, err := readFirewallRows(dir); !errors.Is(err, firewall.ErrStateUninitialized) {
		t.Fatalf("without it: %v", err)
	}
}

func TestReadFirewallRowsWithoutTheDaemon(t *testing.T) {
	profileFixture(t) // no socket
	dir := switchedState(t)
	if rows, err := readFirewallRows(dir); err != nil || len(rows.Blocked) != 1 {
		t.Fatalf("switched host: %+v, %v", rows, err)
	}
	old := t.TempDir()
	if err := errors.Join(os.Mkdir(filepath.Join(old, "firewall"), 0o700),
		os.WriteFile(filepath.Join(old, "firewall", "state.json"), []byte(`{"blocked":[{"ip":"192.0.2.60"}]}`), 0o600)); err != nil {
		t.Fatal(err)
	}
	if rows, err := readFirewallRows(old); err != nil || len(rows.Blocked) != 1 || rows.Blocked[0].IP != "192.0.2.60" {
		t.Fatalf("host not switched yet: %+v, %v", rows, err)
	}
}

// The stale copy would say the address is free.
func TestFirewallLookupFailsWithoutAnAnswer(t *testing.T) {
	const env = "CSM_TEST_LOOKUP_STATE"
	if dir := os.Getenv(env); dir != "" {
		controlSocketPath = filepath.Join(dir, "absent.sock")
		os.Args = []string{"csm", "firewall", "lookup", "192.0.2.50", "--config", filepath.Join(dir, "csm.yaml"), "--config-dir", filepath.Join(dir, "conf.d")}
		main()
		return
	}
	dir := switchedState(t)
	if err := errors.Join(os.Mkdir(filepath.Join(dir, "conf.d"), 0o700),
		os.WriteFile(filepath.Join(dir, "csm.yaml"), []byte(fmt.Sprintf("state_path: %q\n", dir)), 0o600)); err != nil {
		t.Fatal(err)
	}
	lookup := func() (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFirewallLookupFailsWithoutAnAnswer$")
		cmd.Env = append(os.Environ(), env+"="+dir)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := lookup(); err != nil || !strings.Contains(out, "BLOCKED") {
		t.Fatalf("daemon stopped: %v\n%s", err, out)
	}
	holdDatabase(t, dir)
	out, err := lookup()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(out, "the daemon did not answer") {
		t.Fatalf("daemon silent: %v\n%s", err, out)
	}
}

func TestCheckSaysWhenTheBlockListWasMissing(t *testing.T) {
	for problem, want := range map[string]bool{"": false, "disk fault": true} {
		out := captureStderr(t, func() { warnBlockListUnavailable(control.TierRunResult{BlockListError: problem}) })
		if (out != "") != want || want && !strings.Contains(out, "no alert was muted because of it: disk fault") {
			t.Errorf("%q: %q", problem, out)
		}
	}
}

func TestReadFirewallRowsDoesNotIgnoreDaemonErrors(t *testing.T) {
	dir := switchedState(t)
	for name, response := range map[string]control.Response{
		"read failed":  {Error: "disk fault"},
		"no path":      {OK: true, Result: json.RawMessage(`{}`)},
		"no rows":      {OK: true, Result: json.RawMessage(fmt.Sprintf(`{"state_path":%q}`, dir))},
		"null rows":    {OK: true, Result: json.RawMessage(fmt.Sprintf(`{"state_path":%q,"state":null}`, dir))},
		"invalid rows": {OK: true, Result: json.RawMessage(fmt.Sprintf(`{"state_path":%q,"state":[]}`, dir))},
	} {
		t.Run(name, func(t *testing.T) {
			defer fakeDaemon(t, func(control.Request) control.Response { return response })()
			rows, err := readFirewallRows(dir)
			if err == nil || errors.Is(err, firewall.ErrStateUninitialized) || len(rows.Blocked) != 0 {
				t.Fatalf("unavailable rows read as %+v, %v", rows, err)
			}
			if response.Error != "" && !strings.Contains(err.Error(), response.Error) {
				t.Fatalf("lost daemon error: %v", err)
			}
		})
	}
}

func TestReadFirewallRowsWithSilentDaemonAndUnlockedDatabase(t *testing.T) {
	profileFixture(t)
	dir := switchedState(t)
	lock, err := state.AcquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := readFirewallRows(dir)
	lock.Release()
	if !errors.Is(err, firewall.ErrStateHeld) || !strings.Contains(err.Error(), "daemon did not answer") || len(rows.Blocked) != 0 {
		t.Errorf("read offline during a running daemon's failed open: %+v, %v", rows, err)
	}

	// A lock file left after a crash is not a running daemon.
	if err := os.WriteFile(filepath.Join(dir, daemonStateLockFileName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if rows, err := readFirewallRows(dir); err != nil || len(rows.Blocked) != 1 {
		t.Errorf("stopped daemon: %+v, %v", rows, err)
	}
}
