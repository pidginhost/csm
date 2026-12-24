package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCPanelReleasePreflight(t *testing.T) {
	bin := t.TempDir()
	// Server 91 is the licensed test server; 92 exists without destroy
	// protection. Only 91 has the clean base snapshot.
	phctl := `#!/usr/bin/env bash
[ "${PHCTL_FAIL:-}" != 1 ] || exit 1
if [[ "$*" == "compute server get 91 -o json" && -n "${FIXTURE_DETAIL:-}" ]]; then
    printf '%s\n' "$FIXTURE_DETAIL"
    exit 0
fi
case "$*" in
"compute server get 91 -o json") printf '{"id":91,"destroy_protection":true,"networks":{"public":{"ipv4":"192.0.2.10"}}}\n' ;;
"compute server get 94 -o json") printf '{"id":94,"destroy_protection":true,"networks":{"public":{"ipv4":""}}}\n' ;;
"compute server get 92 -o json") printf '{"id":92,"destroy_protection":false,"networks":{"public":{"ipv4":"192.0.2.10"}}}\n' ;;
"compute server snapshot list 91 -o json"|"compute server snapshot list 92 -o json"|"compute server snapshot list 94 -o json") printf '[{"name":"fixture-base-clean","state":"","includes_memory":false},{"name":"memory","state":"","includes_memory":true},{"name":"busy","state":"prepare","includes_memory":false}]\n' ;;
*) echo "server not found" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "phctl"), []byte(phctl), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	const base = "fixture-base-clean"
	for _, tc := range []struct {
		name, tag, server, snapshot, waiver string
		detail                              string
		phctlFail                           bool
		valid                               bool
	}{
		{name: "ordinary branch", valid: true},
		{name: "release without test server", tag: "v9.0.0"},
		{name: "release with test server", tag: "v9.0.0", server: "91", snapshot: base, valid: true},
		{name: "branch with test server", server: "91", snapshot: base, valid: true},
		{name: "server needs a snapshot", tag: "v9.0.0", server: "91"},
		{name: "snapshot needs a server", tag: "v9.0.0", snapshot: base, waiver: "no licensed cPanel server available"},
		{name: "server is an ID", tag: "v9.0.0", server: "cpanel-test", snapshot: base},
		{name: "invalid snapshot name", tag: "v9.0.0", server: "91", snapshot: "fixture;other"},
		{name: "snapshot prefix is not the snapshot", tag: "v9.0.0", server: "91", snapshot: "fixture-base"},
		{name: "missing snapshot", tag: "v9.0.0", server: "91", snapshot: "missing"},
		{name: "header is not a snapshot", tag: "v9.0.0", server: "91", snapshot: "NAME"},
		{name: "mismatched server detail", server: "91", snapshot: base, detail: `{"id":92,"destroy_protection":true,"networks":{"public":{"ipv4":"192.0.2.10"}}}`},
		{name: "ambiguous padded SSH target", server: "91", snapshot: base, detail: `{"id":91,"destroy_protection":true,"networks":{"public":{"ipv4":"192.000.002.010"}}}`},
		{name: "no licensed IPv4", server: "94", snapshot: base},
		{name: "snapshot restores running memory", server: "91", snapshot: "memory"},
		{name: "snapshot operation is incomplete", server: "91", snapshot: "busy"},
		{name: "unknown server", tag: "v9.0.0", server: "93", snapshot: base},
		// CI also deletes the servers it creates; the one licensed host must
		// not be deletable by a cleanup mistake.
		{name: "unprotected server", tag: "v9.0.0", server: "92", snapshot: base},
		{name: "inventory failure", tag: "v9.0.0", server: "91", snapshot: base, phctlFail: true},
		// Releasing without cPanel coverage must be a recorded decision,
		// never a silent warning.
		{name: "acknowledged absence", tag: "v9.0.0", waiver: "no licensed cPanel server available", valid: true},
		{name: "acknowledged absence needs a reason", tag: "v9.0.0", waiver: "1"},
		{name: "whitespace is not a reason", tag: "v9.0.0", waiver: "             "},
		{name: "padded flag is not a reason", tag: "v9.0.0", waiver: "      1      "},
		{name: "long flag is not a reason", tag: "v9.0.0", waiver: "1111111111111"},
		{name: "punctuation is not a reason", tag: "v9.0.0", waiver: "!!!!!!!!!!!!!"},
		{name: "single word is not a reason", tag: "v9.0.0", waiver: "acknowledged"},
		{name: "padded words are not a reason", tag: "v9.0.0", waiver: "   yes yes   "},
		{name: "multiline reason", tag: "v9.0.0", waiver: "no licensed\ncPanel server available"},
		// Keep private identifiers out of the evidence.
		{name: "reason names a host", tag: "v9.0.0", waiver: "server host.example.com is down for maintenance"},
		{name: "reason names an IPv4 address", tag: "v9.0.0", waiver: "server 192.0.2.10 is down for maintenance"},
		{name: "reason names an IPv6 address", tag: "v9.0.0", waiver: "server 2001:db8::10 is down for maintenance"},
		{name: "reason names a mailbox", tag: "v9.0.0", waiver: "ask ops@localhost about the test server"},
		{name: "reason names a path", tag: "v9.0.0", waiver: "the server lost its /home directory"},
		{name: "punctuated sentences", tag: "v9.0.0", waiver: "Test server is down: maintenance. No licensed cPanel server available.", valid: true},
		{name: "padded sentence", tag: "v9.0.0", waiver: "  no licensed cPanel server available  ", valid: true},
		{name: "acknowledgement cannot excuse a broken server", tag: "v9.0.0", server: "91", snapshot: "missing", waiver: "no licensed cPanel server available"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "ci-cpanel-preflight.sh")
			cmd.Env = append(os.Environ(), "FIXTURE_DETAIL="+tc.detail, "CI_COMMIT_TAG="+tc.tag, "INTEGRATION_CPANEL_SERVER="+tc.server,
				"INTEGRATION_CPANEL_SNAPSHOT="+tc.snapshot, "CSM_RELEASE_WITHOUT_CPANEL="+tc.waiver)
			if tc.phctlFail {
				cmd.Env = append(cmd.Env, "PHCTL_FAIL=1")
			}
			output, err := cmd.CombinedOutput()
			if (err == nil) != tc.valid {
				t.Fatalf("error=%v output=%s", err, output)
			}
			if tc.valid && tc.server != "" && strings.TrimSpace(string(output)) != "192.0.2.10" {
				t.Fatalf("configured gate did not return its validated target: %q", output)
			}
			if !tc.valid && !strings.Contains(string(output), "ERROR:") {
				t.Fatalf("missing diagnosis: %s", output)
			}
			// A release published without cPanel coverage must say so in its
			// own log, not only in whoever set the variable's memory.
			if reason := strings.TrimSpace(tc.waiver); len(reason) >= 12 && strings.Contains(string(output), reason) {
				t.Fatal("preflight printed a private waiver reason")
			}
			if tc.valid && tc.waiver != "" && !strings.Contains(string(output), "WITHOUT cPanel coverage") {
				t.Fatalf("release evidence does not disclose the gap: %s", output)
			}
		})
	}
}
