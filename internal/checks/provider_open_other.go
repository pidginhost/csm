//go:build !linux

package checks

import (
	"os"

	"golang.org/x/sys/unix"
)

func openReadable(name string) (*os.File, error) { return os.Open(name) } // #nosec G304 -- see provider.go

func openSiteSettings(name string, followFinal bool) (*os.File, error) {
	flags := 0
	if !followFinal {
		flags = unix.O_NOFOLLOW
	}
	return realOS{}.openRegularFile(name, flags)
}
