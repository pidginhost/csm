package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPamUpdaterTimeoutStopsChildren(t *testing.T) {
	old := pamAuthUpdatePath
	t.Cleanup(func() { pamAuthUpdatePath = old })
	dir := t.TempDir()
	pamAuthUpdatePath = filepath.Join(dir, "pam-auth-update")
	writePAMFile(t, pamAuthUpdatePath, `#!/bin/sh
(echo started > "$1"; sleep 1; echo late > "$1") &
wait
`)
	if err := os.Chmod(pamAuthUpdatePath, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "result")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := execPAMAuthUpdate(ctx, path); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
	if readPAMTestFile(t, path) != "started\n" {
		t.Fatal("child did not start before timeout")
	}
	writePAMFile(t, path, "recovered")
	time.Sleep(time.Second)
	if readPAMTestFile(t, path) != "recovered" {
		t.Fatal("updater child wrote after rollback")
	}
}

func TestPamProfileKeepsSuccessHooksThroughUninstall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	writePAMFile(t, path, pamTestUbuntuStack)
	fakePAMAuthUpdate(t, path, "")
	tail := "auth     optional   pam_csm.so " + pamMarker + "\nsession  optional   pam_csm.so " + pamMarker + "\n"
	runPAMAuthUpdate = func(args ...string) error {
		switch strings.Join(args, " ") {
		case "--package --enable csm":
			writePAMFile(t, path, pamTestUbuntuProfiled+tail)
		case "--package --remove csm":
			writePAMFile(t, path, pamTestUbuntuStack+tail)
		default:
			t.Fatalf("unexpected updater arguments: %v", args)
		}
		return nil
	}
	var out strings.Builder
	if err := pamInstallStacks(&out, nil, []string{path}, false); err != nil {
		t.Fatal(err)
	}
	if got := readPAMTestFile(t, path); got != pamTestUbuntuProfiled+tail {
		t.Fatalf("installed:\n%s", got)
	}
	services, shared := pamServiceFiles, pamSharedAuthStacks
	t.Cleanup(func() { pamServiceFiles, pamSharedAuthStacks = services, shared })
	pamServiceFiles, pamSharedAuthStacks = nil, []string{path}
	if err := pamUninstall(&out, true); err != nil {
		t.Fatal(err)
	}
	if got := readPAMTestFile(t, path); got != pamTestUbuntuStack {
		t.Fatalf("uninstalled:\n%s", got)
	}
}
