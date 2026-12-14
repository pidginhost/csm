package adapter

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/safepath"
)

// VerifyRemoved checks both the source and the generated configuration.
// Status alone cannot rule out torn blocks or a stale Exim rebuild.
func (a *EximAdapter) VerifyRemoved(generated string) error {
	local, _, err := a.readLocalConf()
	if err != nil {
		return err
	}
	for _, marker := range []string{routerBegin, routerEnd, transportBegin, transportEnd, "csm_forward_guard:", "csm_forward_hold:"} {
		if strings.Contains(local, marker) || strings.Contains(generated, marker) {
			return errors.New("forward guard remains in Exim configuration, check the managed blocks and rebuild Exim")
		}
	}
	return nil
}

// PurgeState leaves the shared lock inode and antispam's cancellation
// record intact. A worker started before shutdown can still check them.
func (a *EximAdapter) PurgeState() error {
	dir, err := safepath.OpenDirNoFollow(filepath.Dir(a.badIPsPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	for _, name := range []string{filepath.Base(a.badIPsPath), requestFile} {
		if err := dir.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
