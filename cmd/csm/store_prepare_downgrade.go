package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/store"
)

// runStorePrepareDowngrade checks what an older version will find, and writes
// it again if it is behind.
func runStorePrepareDowngrade(statePath string) (string, error) {
	if statePath == "" {
		return "", errors.New("state path is empty")
	}
	if isDaemonLive() {
		return "", errRestoreDaemonLive
	}
	exists, err := safepath.DirExists(statePath)
	if err != nil {
		return "", err
	}
	if !exists {
		return "nothing was saved on this host yet", nil
	}
	lock, err := acquireStoppedDaemonStateLock(statePath)
	if err != nil {
		return "", err
	}
	defer lock.Release()
	return store.PrepareFirewallDowngrade(statePath)
}

func runStorePrepareDowngradeCLI() {
	words, flags, err := strictArgs(os.Args[3:], "--help", "-h")
	if err != nil || len(words) != 0 {
		if err != nil {
			fmt.Fprintf(os.Stderr, "csm store prepare-downgrade: %v\n", err)
		}
		printStorePrepareDowngradeUsage()
		os.Exit(2)
	}
	if flags["--help"] || flags["-h"] {
		printStorePrepareDowngradeUsage()
		return
	}
	note, err := runStorePrepareDowngrade(loadConfigLiteWith(secretFreeLoadOptions).StatePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm store prepare-downgrade: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(note)
}

func printStorePrepareDowngradeUsage() {
	fmt.Fprintln(os.Stderr, `csm store prepare-downgrade - check the firewall lists and clock for older versions

Usage:
  csm store prepare-downgrade [--config <path>] [--config-dir <path>]

Stop CSM (systemctl stop csm) and run this check before installing an
older package. It refreshes and verifies the copies of the saved lists
and clock. The deploy script runs it when the database formats differ.

On exit 0 read the message. There may be no saved state. If CSM reports
a damaged or missing database, check the copy time. Later changes may be missing.
On exit 1 keep the installed version, fix the error and retry.`)
}
