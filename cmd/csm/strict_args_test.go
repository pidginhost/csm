package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// A word that is not understood can be a mistyped --preview, so nothing may
// run. The account does not exist, which keeps a wrongly accepted call harmless.
func TestDBCleanRefusesUnknownWords(t *testing.T) {
	if raw := os.Getenv("CSM_TEST_DBCLEAN_ARGS"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &os.Args); err != nil {
			t.Fatal(err)
		}
		runDBClean()
		os.Exit(0)
	}
	const acct = "no-such-account-csm-test"
	for _, tc := range []struct {
		args    []string
		refused bool
	}{
		{[]string{"--delete-spam", acct, "--previw"}, true},
		{[]string{"--delete-spam", acct, "preview"}, true},
		{[]string{"--delete-spam", acct, "--preview=true"}, true},
		{[]string{"--delete-spam", acct, "--demote"}, true},
		{[]string{"--delete-spam", acct, "--config"}, true},
		{[]string{"--revoke-user", acct, "39", "--demot"}, true},
		{[]string{"--revoke-user", acct, "39", "40"}, true},
		{[]string{"--revoke-user", acct, "39abc"}, true},
		{[]string{"--revoke-user", acct, "0"}, true},
		{[]string{"--drop-object", acct, "db", "trigger", "name", "--previw"}, true},
		{[]string{"--drop-object", acct, "db", "trigger", "name", "extra"}, true},
		{[]string{"--delete-spam", acct}, false},
		{[]string{"--delete-spam", acct, "--config", "unused.yaml"}, false},
		{[]string{"--delete-spam", "--preview", acct}, false},
		{[]string{"--revoke-user", acct, "39", "--demote", "--dry-run", "--config=unused.yaml"}, false},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			raw, err := json.Marshal(append([]string{"csm", "db-clean"}, tc.args...))
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestDBCleanRefusesUnknownWords$")
			cmd.Env = append(os.Environ(), "CSM_TEST_DBCLEAN_ARGS="+string(raw))
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			_ = cmd.Run()
			refused := strings.Contains(stderr.String(), "Usage: csm db-clean "+tc.args[0]) || strings.Contains(stderr.String(), "Invalid user ID")
			if refused != tc.refused || cmd.ProcessState.ExitCode() != 1 {
				t.Errorf("refused=%v exit=%d, want refused=%v exit=1; stderr %q", refused, cmd.ProcessState.ExitCode(), tc.refused, stderr.String())
			}
		})
	}
}

func TestStrictArgs(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		words  []string
		remove bool
		ok     bool
	}{
		{nil, nil, false, true},
		{[]string{"--remove"}, nil, true, true},
		{[]string{"--config", "--remove"}, nil, false, false},
		{[]string{"--config-dir", "/x", "--remove"}, nil, true, true},
		{[]string{"--remvoe"}, nil, false, false},
		{[]string{"remove"}, []string{"remove"}, false, true},
		{[]string{"-r"}, []string{"-r"}, false, true},
	} {
		words, set, err := strictArgs(tc.args, "--remove")
		if (err == nil) != tc.ok {
			t.Errorf("%q: err = %v", tc.args, err)
			continue
		}
		if tc.ok && (!slices.Equal(words, tc.words) || set["--remove"] != tc.remove) {
			t.Errorf("%q: words=%q remove=%v", tc.args, words, set["--remove"])
		}
	}
}

func TestHardenSeccompArgs(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		remove bool
		ok     bool
	}{
		{nil, false, true},
		{[]string{"--remove"}, true, true},
		{[]string{"remove"}, true, true},
		{[]string{"--remvoe"}, false, false},
		{[]string{"remov"}, false, false},
		{[]string{"--remove", "all"}, false, false},
	} {
		if remove, ok := hardenSeccompArgs(tc.args); remove != tc.remove || ok != tc.ok {
			t.Errorf("%q: remove=%v ok=%v, want %v %v", tc.args, remove, ok, tc.remove, tc.ok)
		}
	}
}
