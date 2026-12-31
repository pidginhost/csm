package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// deployVersion is a stand-in for one release. It logs every start of the
// check, which answers with checkExit.
func deployVersion(t *testing.T, path, version, token, checkExit string) {
	t.Helper()
	writeDeployTestFile(t, path, `#!/bin/bash
case "$1" in
version) echo 'csm `+version+`';;
capabilities) [ '`+token+`' != broken ] || exit 126; echo status.json.v1; [ -z '`+token+`' ] || echo '`+token+`';;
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
		state                            string
		wantEvents, wantVersion, wantOut string
	}{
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
		{name: "rollback to the same format, new version cannot run", installed: "2.0.0", installedToken: db1, packaged: "2.1.0", packagedToken: "broken", check: "1",
			state:      `{"blocked":[], "copy": {"store": "x"}}`,
			wantEvents: "stop\nrehash 2.1.0\nstart csm 2.1.0\nstop\nrehash 2.0.0\nstart csm 2.0.0\n", wantVersion: "2.0.0", wantOut: "rolled back"},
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
				script := filepath.Join(repoRootFromDaemonTest(), rel)
				body := []string{
					"set -euo pipefail", "SERVICE_NAME=csm", "ARTIFACT_NAME=csm-linux-amd64", "CSM_UPGRADE_HEALTH_SETTLE=1",
					"die() { echo \"ERROR: $1\" >&2; exit 1; }", "id() { echo 0; }",
					"detect_auth_header() { :; }", "save_token() { :; }", githubReleaseTagResolverStub(rel),
					"download_package() { command cp \"$TEST_PACKAGE_BINARY\" \"$2/$ARTIFACT_NAME\"; }",
					"download_and_stage_assets() { :; }", "activate_assets() { :; }", "rollback_assets() { :; }",
					"stop_services() { echo stop >> \"$TEST_EVENTS\"; }",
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
					"TEST_EVENTS="+events, "CSM_ALLOW_DOWNGRADE=1", "CONFIG_PATH="+config)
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
