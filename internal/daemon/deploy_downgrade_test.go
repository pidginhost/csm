package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// deployVersion is a stand-in for one release. It logs every start of the
// check, which answers with checkExit.
func deployVersion(t *testing.T, path, version, token, checkExit string) {
	t.Helper()
	writeDeployTestFile(t, path, `#!/bin/bash
case "$1" in
version) echo 'csm `+version+`'
    if [[ "${TEST_PARTIAL_VERSION:-}" = 1 && "$0" = "$BINARY_PATH" && ! -e "$TEST_EVENTS" ]]; then exit 1; fi;;
firewall) [[ "$2" = lookup ]] || exit 1; exit "${TEST_LOOKUP:-0}";;
capabilities)
    case '`+token+`' in
        broken) exit 126;;
        empty) exit 0;;
        partial) echo firewall.db.v1; exit 1;;
    esac
    echo status.json.v1
    [ -z '`+token+`' ] || echo '`+token+`';;
config) [ "$2" = show ] && [ "$3" = --json ] || exit 1; printf '{"state_path":"%s"}\n' "$TEST_STATE_DIR";;
rehash) echo 'rehash `+version+`' >> "$TEST_EVENTS";;
doctor) exit 1;;
store) [ "$2" = prepare-downgrade ] || exit 9; echo 'check `+version+`' >> "$TEST_EVENTS"; exit `+checkExit+`;;
esac
`)
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

// An older version reads copies of the firewall rows. Neither a downgrade nor
// a rollback may start it before the copies are proven.
func TestDeployChecksFirewallRowsBeforeAnOlderVersion(t *testing.T) {
	const db1, db2 = "firewall.db.v1", "firewall.db.v2"
	// Every new version is unhealthy, so an upgrade always rolls back.
	for _, tc := range []struct {
		name                             string
		installed, installedToken        string
		packaged, packagedToken, check   string
		state, lease, pending, stopFail  string
		partialVersion, lookup           string
		wantEvents, wantVersion, wantOut string
	}{
		{name: "downgrade, failed version printed a triple", installed: "1.0.0", installedToken: db1, packaged: "2.0.0", check: "1", partialVersion: "1",
			wantEvents: "stop\ncheck 1.0.0\nstart csm 1.0.0\n", wantVersion: "1.0.0", wantOut: "nothing was changed"},
		{name: "downgrade, build metadata contains a triple", installed: "dev (build: 1.0.0)", installedToken: db1, packaged: "2.0.0", check: "1",
			wantEvents: "stop\ncheck dev (build: 1.0.0)\nstart csm dev (build: 1.0.0)\n", wantVersion: "dev (build: 1.0.0)", wantOut: "nothing was changed"},
		{name: "downgrade, different build of the same version", installed: "2.0.0 (build: newer)", installedToken: db1, packaged: "2.0.0", check: "1",
			wantEvents: "stop\ncheck 2.0.0 (build: newer)\nstart csm 2.0.0 (build: newer)\n", wantVersion: "2.0.0 (build: newer)", wantOut: "nothing was changed"},
		{name: "rollback, checker printed partial capabilities", installed: "1.0.0", packaged: "2.0.0", packagedToken: "partial", check: "1",
			state:      `{"blocked":[]}`,
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, target rejects unstamped rows", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1", lookup: "1",
			state:      `{"blocked":[{"ip":"192.0.2.1","blocked_at":"broken"}]}`,
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, unreadable unstamped lease", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1",
			state: `{"blocked":[]}`, lease: `{"lease":"broken","boot_id":"boot","since_boot":2}`,
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "downgrade, same format", installed: "2.1.0", installedToken: db1, packaged: "2.0.0", packagedToken: db1, check: "1",
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\nrehash 2.1.0\nstart csm 2.1.0\n", wantVersion: "2.1.0"},
		{name: "downgrade, checked", installed: "2.0.0", installedToken: db1, packaged: "1.0.0", check: "0",
			wantEvents: "stop\ncheck 2.0.0\nrehash 1.0.0\nstart csm 1.0.0\nstop\nrehash 2.0.0\nstart csm 2.0.0\n", wantVersion: "2.0.0"},
		{name: "downgrade, refused", installed: "2.0.0", installedToken: db1, packaged: "1.0.0", check: "1",
			wantEvents: "stop\ncheck 2.0.0\nstart csm 2.0.0\n", wantVersion: "2.0.0", wantOut: "nothing was changed"},
		{name: "downgrade, another format", installed: "3.0.0", installedToken: db2, packaged: "2.0.0", packagedToken: db1, check: "1",
			wantEvents: "stop\ncheck 3.0.0\nstart csm 3.0.0\n", wantVersion: "3.0.0", wantOut: "nothing was changed"},
		{name: "rollback, same format", installed: "2.0.0", installedToken: db1, packaged: "2.1.0", packagedToken: db1, check: "1",
			wantEvents: "stop\nrehash 2.1.0\nstart csm 2.1.0\nstop\nrehash 2.0.0\nstart csm 2.0.0\n", wantVersion: "2.0.0", wantOut: "rolled back"},
		{name: "rollback, no database in either", installed: "1.0.0", packaged: "1.1.0", check: "1",
			wantEvents: "stop\nrehash 1.1.0\nstart csm 1.1.0\nstop\nrehash 1.0.0\nstart csm 1.0.0\n", wantVersion: "1.0.0", wantOut: "rolled back"},
		{name: "rollback, checked", installed: "1.0.0", packaged: "2.0.0", packagedToken: db1, check: "0",
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\ncheck 2.0.0\nrehash 1.0.0\nstart csm 1.0.0\n", wantVersion: "1.0.0", wantOut: "rolled back"},
		{name: "rollback, refused", installed: "1.0.0", packaged: "2.0.0", packagedToken: db1, check: "1",
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\ncheck 2.0.0\n", wantVersion: "2.0.0", wantOut: "store prepare-downgrade"},
		{name: "rollback, new version cannot run, rows of an older version", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1",
			state:      `{"blocked":[]}`,
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\nrehash 1.0.0\nstart csm 1.0.0\n", wantVersion: "1.0.0", wantOut: "rolled back"},
		{name: "rollback, new version cannot run, a copy", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1",
			state:      `{"blocked":[], "copy": {"store": "x"}}`,
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, target format alone does not prove a match", installed: "2.0.0", installedToken: db1, packaged: "2.1.0", packagedToken: "broken", check: "1",
			state:      `{"blocked":[], "copy": {"store": "x"}}`,
			wantEvents: "stop\nrehash 2.1.0\nstart csm 2.1.0\nstop\n", wantVersion: "2.1.0", wantOut: "in place"},
		{name: "rollback, partial target capabilities", installed: "1.0.0", installedToken: "partial", packaged: "2.0.0", packagedToken: db1, check: "1",
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\ncheck 2.0.0\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, empty capabilities", installed: "1.0.0", packaged: "2.0.0", packagedToken: "empty", check: "1",
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, missing file", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1",
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, truncated file", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1", state: `{"blocked":[`,
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, split stamp in the effective state directory", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1",
			state: `{"blocked":[], "copy"
				: {"store":"x"}}`,
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, only the lease is stamped", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1",
			state: `{"blocked":[]}`, lease: `{"copy":{}}`,
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, unfinished restore", installed: "1.0.0", packaged: "2.0.0", packagedToken: "broken", check: "1",
			state: `{"blocked":[]}`, pending: "replace_list.json",
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "in place"},
		{name: "rollback, stop failed", installed: "1.0.0", packaged: "2.0.0", packagedToken: db1, check: "0", stopFail: "2",
			wantEvents: "stop\nrehash 2.0.0\nstart csm 2.0.0\nstop\n", wantVersion: "2.0.0", wantOut: "could not stop"},
		{name: "downgrade, stop failed", installed: "2.0.0", installedToken: db1, packaged: "1.0.0", check: "0", stopFail: "1",
			wantEvents: "stop\nstart csm 2.0.0\n", wantVersion: "2.0.0", wantOut: "could not stop"},
	} {
		for _, rel := range deployScriptPaths {
			t.Run(rel+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				installDir, stateDir := filepath.Join(dir, "install"), filepath.Join(dir, "saved state")
				binary, packaged := filepath.Join(installDir, "csm"), filepath.Join(dir, "new")
				deployVersion(t, binary, tc.installed, tc.installedToken, tc.check)
				deployVersion(t, packaged, tc.packaged, tc.packagedToken, tc.check)
				config := filepath.Join(dir, "csm.yaml")
				writeDeployTestFile(t, config, "hostname: test\nstate_path: \""+stateDir+"\" # moved\n")
				if tc.state != "" {
					writeDeployTestFile(t, filepath.Join(stateDir, "firewall", "state.json"), tc.state)
				}
				if tc.lease != "" {
					writeDeployTestFile(t, filepath.Join(stateDir, "firewall", "lease.json"), tc.lease)
				}
				if tc.pending != "" {
					writeDeployTestFile(t, filepath.Join(stateDir, tc.pending), "{}")
				}
				script := filepath.Join(repoRootFromDaemonTest(), rel)
				body := []string{
					"set -euo pipefail", "SERVICE_NAME=csm", "ARTIFACT_NAME=csm-linux-amd64", "CSM_UPGRADE_HEALTH_SETTLE=1",
					"die() { echo \"ERROR: $1\" >&2; exit 1; }", "id() { echo 0; }",
					"detect_auth_header() { :; }", "save_token() { :; }", githubReleaseTagResolverStub(rel),
					"download_package() { command cp \"$TEST_PACKAGE_BINARY\" \"$2/$ARTIFACT_NAME\"; }",
					"download_and_stage_assets() { :; }", "activate_assets() { :; }", "rollback_assets() { :; }",
					`stops=0; stop_services() { echo stop >> "$TEST_EVENTS"; stops=$((stops + 1)); [ "$TEST_STOP_FAIL" != "$stops" ]; }`,
					"start_services() { echo \"start $(\"$BINARY_PATH\" version)\" >> \"$TEST_EVENTS\"; }",
					"systemctl() { :; }", "sleep() { :; }", "lsattr() { :; }", "chattr() { :; }",
				}
				for _, fn := range []string{"rollback_upgrade", "cleanup_upgrade_backup", "version_key", "refuse_downgrade", "prepare_older_version", "verify_upgrade_health", "do_upgrade"} {
					body = append(body, extractShellFunction(t, script, fn))
				}
				wrapper, events := filepath.Join(dir, "upgrade.sh"), filepath.Join(dir, "events")
				writeDeployTestFile(t, wrapper, strings.Join(append(body, "do_upgrade"), "\n"))
				cmd := exec.Command("/bin/bash", wrapper)
				cmd.Env = withEnv(os.Environ(), "INSTALL_DIR="+installDir, "BINARY_PATH="+binary, "TEST_PACKAGE_BINARY="+packaged,
					"TEST_EVENTS="+events, "CSM_ALLOW_DOWNGRADE=1", "CONFIG_PATH="+config, "TEST_STATE_DIR="+stateDir, "TEST_STOP_FAIL="+tc.stopFail, "TEST_PARTIAL_VERSION="+tc.partialVersion, "TEST_LOOKUP="+tc.lookup)
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Errorf("an unhealthy or refused version was reported as installed:\n%s", out)
				}
				if got, readErr := os.ReadFile(events); readErr != nil || string(got) != tc.wantEvents {
					t.Errorf("order: %v\n%s\nwant:\n%s\noutput:\n%s", readErr, got, tc.wantEvents, out)
				}
				if version, versionErr := exec.Command(binary, "version").Output(); versionErr != nil || strings.TrimSpace(string(version)) != "csm "+tc.wantVersion {
					t.Errorf("installed %s, %v; want %s", version, versionErr, tc.wantVersion)
				}
				if !strings.Contains(string(out), tc.wantOut) {
					t.Errorf("output does not say %q:\n%s", tc.wantOut, out)
				}
			})
		}
	}
}

// Any account can give a process the daemon's command line. It must neither
// hold up an upgrade nor be killed by it. Only a program of root's that runs
// from the installed binary, replaced since or not, is the daemon.
func TestDeployRequiresStoppedService(t *testing.T) {
	for _, rel := range deployScriptPaths {
		for _, tc := range []struct {
			name, systemctl, pgrep string
			process                string
			unkillable, unreadable bool
			wantStopped, wantAlive bool
		}{
			{name: "stopped", systemctl: "0", pgrep: "1", wantStopped: true},
			{name: "stop failed", systemctl: "1", pgrep: "1"},
			{name: "query failed", systemctl: "0", pgrep: "2"},
			{name: "still running", systemctl: "0", pgrep: "0", process: "ours", unkillable: true, wantAlive: true},
			{name: "killed", systemctl: "0", pgrep: "0", process: "ours", wantStopped: true},
			{name: "replaced binary killed", systemctl: "0", pgrep: "0", process: "replaced", wantStopped: true},
			{name: "replaced under linked install directory", systemctl: "0", pgrep: "0", process: "alias", wantStopped: true},
			{name: "deleted binary killed", systemctl: "0", pgrep: "0", process: "deleted", wantStopped: true},
			{name: "cannot identify live executable", systemctl: "0", pgrep: "0", process: "replaced", unreadable: true, wantAlive: true},
			{name: "setuid process after query", systemctl: "0", pgrep: "0", process: "setuid", wantStopped: true, wantAlive: true},
			{name: "only a process title", systemctl: "0", pgrep: "0", process: "title", wantStopped: true, wantAlive: true},
			{name: "literal deleted suffix", systemctl: "0", pgrep: "0", process: "suffix", wantStopped: true, wantAlive: true},
			{name: "same binary, another command", systemctl: "0", pgrep: "0", process: "check", wantStopped: true, wantAlive: true},
			{name: "same command line, another program", systemctl: "0", pgrep: "0", process: "other", wantStopped: true, wantAlive: true},
			{name: "exited since the query", systemctl: "0", pgrep: "0", process: "gone", wantStopped: true},
		} {
			t.Run(rel+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				binary, other := filepath.Join(dir, "csm"), filepath.Join(dir, "other")
				shell, err := os.ReadFile("/bin/bash")
				if err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{binary, other} {
					if err = os.WriteFile(path, shell, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				if tc.process == "alias" {
					alias := filepath.Join(t.TempDir(), "install")
					if err = os.Symlink(dir, alias); err != nil {
						t.Fatal(err)
					}
					binary = filepath.Join(alias, "csm")
				}
				pid := "999999999"
				var exited chan struct{}
				if tc.process != "" && tc.process != "gone" {
					run := binary
					switch tc.process {
					case "other", "title":
						run = other
					case "suffix":
						run = binary + " (deleted)"
						if err = os.Rename(other, run); err != nil {
							t.Fatal(err)
						}
					}
					// The daemon command is argv[1]. A different command can
					// still include the full string in another argument.
					args := []string{binary, "daemon"}
					switch tc.process {
					case "check":
						args = []string{binary, "check", binary + " daemon"}
					case "title":
						args = []string{binary + " daemon"}
					}
					if len(args) > 1 {
						writeDeployTestFile(t, filepath.Join(dir, args[1]), "read -r _\n")
					}
					daemon := &exec.Cmd{Path: run, Args: args, Dir: dir}
					if _, err = daemon.StdinPipe(); err != nil {
						t.Fatal(err)
					}
					if err = daemon.Start(); err != nil {
						t.Fatal(err)
					}
					exited = make(chan struct{})
					go func() { _ = daemon.Wait(); close(exited) }()
					t.Cleanup(func() { _ = daemon.Process.Kill(); <-exited })
					pid = strconv.Itoa(daemon.Process.Pid)
				}
				switch tc.process {
				case "replaced", "alias":
					if err = os.Rename(other, binary); err != nil {
						t.Fatal(err)
					}
				case "deleted":
					if err = os.Remove(binary); err != nil {
						t.Fatal(err)
					}
				}
				body := []string{
					"set -euo pipefail", "SERVICE_NAME=csm", "BINARY_PATH=" + binary,
					"systemctl() { return " + tc.systemctl + "; }",
					`pgrep() { [[ "$*" == *"-U 0"* ]] || return 3; [ ` + tc.pgrep + ` != 0 ] || echo ` + pid + `; return ` + tc.pgrep + `; }`,
					"kill() { echo 'numeric PID signal' >&2; return 1; }",
					"sleep() { echo waiting; command sleep 0.02; }", "remove_legacy_timers() { :; }",
				}
				if tc.unreadable {
					body = append(body, "readlink() { return 1; }")
				}
				if tc.process == "setuid" {
					// The PID now has a different real user but the same effective user.
					body = append(body, `awk() { echo "$((EUID+1)) $EUID"; }`)
				}
				if tc.unkillable {
					body = append(body, "python3() { :; }")
				}
				script := filepath.Join(repoRootFromDaemonTest(), rel)
				body = append(body, extractShellFunction(t, script, "daemon_pids"), extractShellFunction(t, script, "stop_services"),
					"if stop_services; then exit 0; else exit 1; fi")
				out, err := exec.Command("/bin/bash", "-c", strings.Join(body, "\n")).CombinedOutput()
				if (err == nil) != tc.wantStopped {
					t.Fatalf("stop_services returned %v, want stopped %v: %s", err, tc.wantStopped, out)
				}
				if tc.wantStopped && tc.wantAlive && strings.Contains(string(out), "waiting") {
					t.Errorf("waited for an unrelated process: %s", out)
				}
				if tc.unkillable && !strings.Contains(string(out), "SIGKILL") {
					t.Errorf("did not try to stop the daemon: %s", out)
				}
				if exited != nil {
					alive := true
					select {
					case <-exited:
						alive = false
					case <-time.After(200 * time.Millisecond):
					}
					if alive != tc.wantAlive {
						t.Fatalf("process alive %v, want %v: %s", alive, tc.wantAlive, out)
					}
				}
			})
		}
	}
}

func TestDeployStopImplementationsMatch(t *testing.T) {
	for _, name := range []string{"daemon_pids", "stop_services"} {
		first := extractShellFunction(t, filepath.Join(repoRootFromDaemonTest(), deployScriptPaths[0]), name)
		for _, rel := range deployScriptPaths[1:] {
			if first != extractShellFunction(t, filepath.Join(repoRootFromDaemonTest(), rel), name) {
				t.Errorf("%s differs in %s", name, rel)
			}
		}
	}
}
