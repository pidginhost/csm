//go:build !linux

package checks

import "os"

func openReadable(name string) (*os.File, error) { return os.Open(name) } // #nosec G304 -- see provider.go

func openSiteSettings(name string, lookupFlags int) (*os.File, error) {
	return realOS{}.openRegularFile(name, lookupFlags)
}

func openLinkedReadable(name string) (*os.File, error) { return openSiteSettings(name, 0) }

func onKernelFilesystem(error) bool { return false }
