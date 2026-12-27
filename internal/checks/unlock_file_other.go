//go:build !linux

package checks

import "os"

func lockFlags(*os.File) (int, error) { return 0, nil }

func relockFile(*os.File, int) error { return nil }

func unlockFile(*os.File) (func() error, error) { return nil, nil }
