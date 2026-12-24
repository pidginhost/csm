//go:build !linux

package checks

import "os"

func unlockFile(*os.File) (bool, error) { return false, nil }
