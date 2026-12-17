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
	return unlinkStdio(f)
}

func unlinkStdio(f *os.File) (*os.File, error) {
	if err := os.Remove(f.Name()); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
