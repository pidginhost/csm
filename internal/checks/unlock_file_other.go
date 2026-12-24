//go:build !linux

package checks

import "os"

func unlockFile(*os.File) (func() error, error) { return nil, nil }
