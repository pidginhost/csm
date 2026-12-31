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
	fmt.Fprintln(os.Stderr, `csm store prepare-downgrade - check the firewall rows an older version will read

Usage:
  csm store prepare-downgrade [--config <path>] [--config-dir <path>]

Older versions read the saved blocks and allows from a copy beside the
firewall database. This writes the copy again and compares it with the
database. Run it after stopping CSM and before installing an older package.
The deploy script runs it on its own.

Exits 1 if the older version would start with wrong or missing rows.

Requires the daemon to be stopped (systemctl stop csm).`)
}
