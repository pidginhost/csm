package main

import (
	"context"
	"fmt"
	"os"

	"github.com/pidginhost/csm/internal/geoip"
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
		_ = reader.Stop()
	}, nil
}

// openGeoIPReader gives a command its own GeoIP parse workers until stop. It
// is a seam for tests, which must not start units.
var openGeoIPReader = func() (reader geoip.Reader, stop func(), err error) {
	binary, err := ownBinary()
	if err != nil {
		return nil, nil, err
	}
	unit, err := cliParseWorkerUnit(binary)
	if err != nil {
		return nil, nil, err
	}
	prefix := func(slot int) string { return fmt.Sprintf("%s-geoip%d", unit.Prefix, slot) }
	workers, err := parseworker.NewGeoIPReader(parseworker.RemoteConfig{
		Launch: func(slot int) workerproc.Launcher {
			own := unit
			own.Prefix = prefix(slot)
			own.FileSizeLimit = parseworker.GeoIPFileSize(slot)
			return workerproc.UnitLauncher(own)
		},
		Log: unit.Log,
	})
	if err != nil {
		return nil, nil, err
	}
	return workers, func() {
		_ = workers.Stop()
		// A lookup can run many times a day. Each would leave a slice behind.
		for slot := range parseworker.GeoIPSlots {
			workerproc.RemoveSlice(prefix(slot))
		}
	}, nil
}

// downloadGeoIP updates the databases in dbDir, which only workers read.
func downloadGeoIP(dbDir, accountID, licenseKey string, editions []string) []geoip.EditionResult {
	reader, stop, err := openGeoIPReader()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Downloads cannot be read: %v\n", err)
		return geoip.Update(context.Background(), nil, dbDir, accountID, licenseKey, editions)
	}
	defer stop()
	return geoip.Update(context.Background(), reader, dbDir, accountID, licenseKey, editions)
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
		fmt.Fprintf(os.Stderr, "Downloads cannot be read: %v\n", err)
		os.Exit(1)
	}
	defer stop()
	download()
}
