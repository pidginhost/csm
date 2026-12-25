package main

import (
	"fmt"
	"os"

	"github.com/pidginhost/csm/internal/parseworker"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/workerproc"
)

// installRemoteReader gives a download command its own parse workers, since
// replies are never parsed in this process. stop has to run before the
// command exits.
func installRemoteReader(binary string) (stop func(), err error) {
	unit, err := cliParseWorkerUnit(binary)
	if err != nil {
		return nil, err
	}
	reader, err := parseworker.NewRemoteReader(parseworker.RemoteConfig{
		Launch: func(slot int) workerproc.Launcher {
			own := unit
			own.Prefix = fmt.Sprintf("%s-remote%d", unit.Prefix, slot)
			return workerproc.UnitLauncher(own)
		},
		Log: unit.Log,
	})
	if err != nil {
		return nil, err
	}
	remotedata.SetReader(reader)
	return func() {
		remotedata.SetReader(nil)
		_ = reader.Stop()
	}, nil
}

// withRemoteReader runs download with replies parsed in workers, and ends the
// command when they cannot be.
func withRemoteReader(download func()) {
	binary, err := ownBinary()
	var stop func()
	if err == nil {
		stop, err = installRemoteReader(binary)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Downloaded lists cannot be read: %v\n", err)
		os.Exit(1)
	}
	defer stop()
	download()
}
