package main

import (
	"os"

	"github.com/pidginhost/csm/internal/atomicio"
)

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicio.WriteConfig(path, data, mode)
}

func syncParentDir(dir string) error {
	return atomicio.SyncParentDir(dir)
}
