package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/control"
)

func TestPHPRelayFlagsOnEitherSideOfTheKey(t *testing.T) {
	t.Setenv("USER", "op")
	const key = "site.example:/form.php"
	ignore := control.PHPRelayIgnoreScriptRequest{ScriptKey: key, ForHours: 24, Persist: true, Reason: "contact form", AddedBy: "op"}
	for _, tc := range []struct {
		args []string
		cmd  string
		want any
	}{
		{[]string{"ignore-script", key, "--for-hours", "24", "--persist", "--reason", "contact form"}, control.CmdPHPRelayIgnoreScript, ignore},
		{[]string{"ignore-script", "--for-hours", "24", "--persist", "--reason", "contact form", key}, control.CmdPHPRelayIgnoreScript, ignore},
		{[]string{"ignore-script", "--persist", key, "--for-hours=24", "--reason=contact form"}, control.CmdPHPRelayIgnoreScript, ignore},
		{[]string{"unignore", key, "--persist"}, control.CmdPHPRelayUnignore, control.PHPRelayUnignoreRequest{ScriptKey: key, Persist: true}},
		{[]string{"unignore", key}, control.CmdPHPRelayUnignore, control.PHPRelayUnignoreRequest{ScriptKey: key}},
		{[]string{"dry-run", "off", "--persist"}, control.CmdPHPRelayDryRun, control.PHPRelayDryRunRequest{Mode: "off", Persist: true}},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			sent := false
			cleanup := fakeDaemon(t, func(req control.Request) control.Response {
				sent = true
				got := reflect.New(reflect.TypeOf(tc.want))
				if err := json.Unmarshal(req.Args, got.Interface()); err != nil || req.Cmd != tc.cmd || got.Elem().Interface() != tc.want {
					t.Errorf("request %s %+v (%v), want %s %+v", req.Cmd, got.Elem(), err, tc.cmd, tc.want)
				}
				return control.Response{OK: true, Result: json.RawMessage(`{}`)}
			})
			defer cleanup()
			captureStdout(t, func() {
				if err := dispatchPHPRelay(tc.args); err != nil {
					t.Errorf("refused: %v", err)
				}
			})
			if !sent {
				t.Error("nothing reached the daemon")
			}
		})
	}
}

func TestPHPRelayRefusesBadArgs(t *testing.T) {
	cleanup := fakeDaemon(t, func(req control.Request) control.Response {
		t.Errorf("daemon got %s %s", req.Cmd, req.Args)
		return control.Response{OK: true, Result: json.RawMessage(`{}`)}
	})
	defer cleanup()
	const key = "site.example:/form.php"
	for _, args := range [][]string{
		{"ignore-script"}, {"ignore-script", key, "extra"}, {"ignore-script", key, "--persist", "extra"},
		{"ignore-script", "--for-hours", "0", key}, {"ignore-script", "--for-hours", "-5", key},
		{"unignore", "--persist"}, {"dry-run", "--persist"}, {"dry-run", "maybe", "--persist"},
	} {
		captureStdout(t, func() {
			if err := dispatchPHPRelay(args); err == nil {
				t.Errorf("accepted %q", args)
			}
		})
	}
}
