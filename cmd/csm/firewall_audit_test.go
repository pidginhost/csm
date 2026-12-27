package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/control"
)

func TestFirewallAuditSendsItsLimit(t *testing.T) {
	for limit, want := range map[string]int{"": 50, "5": 5} {
		args := []string{"csm", "firewall", "audit"}
		if limit != "" {
			args = append(args, limit)
		}
		cleanup := fakeDaemon(t, func(req control.Request) control.Response {
			var got control.FirewallAuditArgs
			if err := json.Unmarshal(req.Args, &got); err != nil || got.Limit != want {
				t.Errorf("limit %q sent %+v (%v), want %d", limit, got, err, want)
			}
			return control.Response{OK: true, Result: json.RawMessage(`{"lines":["entry"]}`)}
		})
		if out := runCLI(t, args, runFirewall); out != "entry\n" {
			t.Errorf("limit %q printed %q", limit, out)
		}
		cleanup()
	}
}

func TestFirewallAuditRefusesABadLimit(t *testing.T) {
	const childEnv = "CSM_TEST_FIREWALL_AUDIT_LIMIT"
	if limit := os.Getenv(childEnv); limit != "" {
		os.Args = []string{"csm", "firewall", "audit", limit}
		runFirewall()
		os.Exit(0)
	}
	for _, limit := range []string{"0", "-5", "all", "10x", "99999999999999999999"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFirewallAuditRefusesABadLimit$")
		cmd.Env = append(os.Environ(), childEnv+"="+limit)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Invalid limit '"+limit+"'") {
			t.Errorf("limit %q: err %v, output %q", limit, err, out)
		}
	}
}
