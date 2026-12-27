package checks

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/pidginhost/csm/internal/safepath"
)

// commitVirtualPatchTemp installs tmp as the .htaccess of the pinned
// directory, or puts the previous state back. dir is the path the patch was
// asked for; it must still lead to pinned, or the rule protects nothing there.
func commitVirtualPatchTemp(dir string, pinned *safepath.Dir, tmp string, state, tempState htaccessState) error {
	const htaccess = ".htaccess"
	if !state.existed {
		if err := pinned.RenameTo(tmp, pinned, htaccess); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf(".htaccess changed while preparing virtual-patch")
			}
			return fmt.Errorf("committing new .htaccess: %v", err)
		}
		err := htaccessStateMatches(pinned, htaccess, tempState)
		if err != nil {
			err = fmt.Errorf("temporary .htaccess changed before commit: %v", err)
		} else {
			err = virtualPatchDirUnchanged(dir, pinned)
		}
		if err != nil {
			if rollbackErr := pinned.RenameTo(htaccess, pinned, tmp); rollbackErr != nil {
				return fmt.Errorf("%w: %v; rollback failed: %v", errVirtualPatchRollbackIncomplete, err, rollbackErr)
			}
			return err
		}
		return nil
	}

	if err := pinned.ExchangeTo(tmp, pinned, htaccess); err != nil {
		return fmt.Errorf("atomically exchanging .htaccess: %v", err)
	}
	err := htaccessStateMatches(pinned, tmp, state)
	if err != nil {
		err = fmt.Errorf(".htaccess changed while preparing virtual-patch: %v", err)
	} else if err = htaccessStateMatches(pinned, htaccess, tempState); err != nil {
		err = fmt.Errorf("temporary .htaccess changed before commit: %v", err)
	} else if err = virtualPatchDirUnchanged(dir, pinned); err == nil {
		if err = pinned.Remove(tmp); err != nil {
			err = fmt.Errorf("removing replaced .htaccess: %v", err)
		}
	}
	if err != nil {
		if rollbackErr := pinned.ExchangeTo(tmp, pinned, htaccess); rollbackErr != nil {
			return fmt.Errorf("%w: %v; rollback failed: %v", errVirtualPatchRollbackIncomplete, err, rollbackErr)
		}
		return err
	}
	return nil
}

func virtualPatchDirUnchanged(dir string, pinned *safepath.Dir) error {
	current, err := safepath.OpenDirNoFollow(dir)
	if err != nil {
		return fmt.Errorf("directory changed while writing virtual-patch: %w", err)
	}
	defer func() { _ = current.Close() }()
	same, err := pinned.SameFile(current)
	if err != nil {
		return err
	}
	if !same {
		return fmt.Errorf("directory changed while writing virtual-patch: %s", dir)
	}
	return nil
}
