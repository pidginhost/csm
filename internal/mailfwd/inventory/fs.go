package inventory

import (
	"path/filepath"

	"github.com/pidginhost/csm/internal/checks"
)

// osFS is the production FS backed by the real filesystem.
type osFS struct{}

func (osFS) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

func (osFS) ReadFile(name string) ([]byte, error) {
	return checks.ReadAccountFile(name)
}
