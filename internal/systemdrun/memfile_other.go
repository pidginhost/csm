//go:build !linux

package systemdrun

import "os"

// memoryFile stands in for a memfd where there is no systemd either, so the
// callers' tests run on developer machines.
func memoryFile() (*os.File, error) {
	f, err := os.CreateTemp("", "csm-unit-stdio-*")
	if err != nil {
		return nil, err
	}
	return f, os.Remove(f.Name())
}
