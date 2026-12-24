package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/antispam/hostfacts"
	"github.com/pidginhost/csm/internal/antispam/txn"
	"github.com/pidginhost/csm/internal/antispam/worker"
	"github.com/pidginhost/csm/internal/eximlock"
	"github.com/pidginhost/csm/internal/ipmap"
	"github.com/pidginhost/csm/internal/mailfwd/adapter"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

type mailState struct {
	held, replaced, learning, lookup string
	purgeGuard                       func() error
}

var installedMail = mailState{
	held:       adapter.QuarantineDir,
	replaced:   antispam.ReplacedDir,
	learning:   antispam.DefaultLearningDir,
	lookup:     ipmap.DefaultPath,
	purgeGuard: adapter.NewEximAdapter().PurgeState,
}

func (m mailState) preflight() error {
	return errors.Join(heldMailBlocksPurge(m.held), checkMailCopies(m.replaced, hostfacts.CollectInstalled))
}

func (m mailState) blocker() error {
	return mailStateBlocksPurge(m.replaced, m.held)
}

// The daemon is stopped, but a transient worker may outlive it.
func revertMailIntegrations() error {
	cpanel := platform.Detect().IsCPanel()
	if cpanel {
		if err := adapter.NewEximServiceAdapter().Remove(); err != nil {
			return fmt.Errorf("forward guard: %w", err)
		}
	}
	if err := revertAntispam(invalidatePending, hostfacts.CollectInstalled, worker.Run); err != nil {
		return fmt.Errorf("antispam: %w", err)
	}
	if cpanel {
		f := hostfacts.CollectInstalled()
		if f.GeneratedErr != nil && !errors.Is(f.GeneratedErr, fs.ErrNotExist) {
			return fmt.Errorf("checking generated Exim configuration: %w", f.GeneratedErr)
		}
		if err := adapter.NewEximAdapter().VerifyRemoved(f.GeneratedConf); err != nil {
			return err
		}
	}
	// Disable may already have removed the managed destination. Never
	// overwrite a foreign file or guess permissions for a missing one.
	n, err := countFiles(antispam.ReplacedDir)
	if err != nil {
		return err
	}
	if n > 0 {
		fmt.Printf("  Warning: %d mail configuration copies kept in %s for manual recovery\n", n, antispam.ReplacedDir)
	}
	return nil
}

func invalidatePending(ctx context.Context) error {
	// Submitting a request creates this directory before launching a
	// worker. Avoid creating mail state on a host that has none.
	dir, err := safepath.OpenDirNoFollow(eximlock.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = dir.Close()
	return worker.Invalidate(ctx)
}

func revertAntispam(invalidate func(context.Context) error, collect func() antispam.HostFacts,
	run func(context.Context, antispam.Request) (antispam.Result, error)) error {
	ctx := context.Background()
	if err := invalidate(ctx); err != nil {
		return err
	}
	// Use the reconciler's ownership checks. A missing completion record
	// alone cannot rule out managed files or stale generated hooks.
	f := collect()
	for _, target := range f.Targets {
		if target.Err != nil && !errors.Is(target.Err, fs.ErrNotExist) {
			return fmt.Errorf("checking %s: %w", target.Path, target.Err)
		}
	}
	if !antispam.Assess(false, antispam.Settings{}, f).Installed {
		return nil
	}
	result, err := run(ctx, antispam.UninstallRequest())
	if err != nil {
		return err
	}
	if result.Busy {
		return errors.New("another CSM mail change holds the lock, try again")
	}
	if result.FailedStep == txn.StepPreconditions && result.Rollback == antispam.RollbackNone {
		return fmt.Errorf("CSM did not change the spam filter settings: %s", result.Error)
	}
	if !result.OK {
		return fmt.Errorf("%s failed (rollback %s): %s", result.FailedStep, result.Rollback, result.Error)
	}
	if result.Operation != antispam.OpUninstall {
		return errors.New("worker did not confirm uninstall")
	}
	if result.Roundcube != "" {
		fmt.Printf("  Warning: Roundcube %s\n", result.Roundcube)
	}
	return nil
}

// Only the newest copy for a currently managed file will be consumed.
// Find other copies before uninstall changes any host settings.
func checkMailCopies(dir string, collect func() antispam.HostFacts) error {
	n, err := countFiles(dir)
	if err != nil || n == 0 {
		return err
	}
	copies, err := hostfacts.Replaced(dir)
	if err != nil {
		return err
	}
	managed := make(map[string]bool)
	for _, target := range collect().Targets {
		if antispam.ManagedFor(target.Kind, target.Content) {
			managed[target.Path] = true
		}
	}
	for _, backup := range copies {
		if managed[backup.Path] {
			delete(managed, backup.Path)
			n--
		}
	}
	if n > 0 {
		return fmt.Errorf("%d mail configuration copies in %s cannot be restored automatically, review and move them before purging", n, dir)
	}
	return nil
}

func heldMailBlocksPurge(dir string) error {
	n, err := countFiles(dir)
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("%d held forwarded message(s) in %s: release or delete them", n, dir)
	}
	return nil
}

func mailStateBlocksPurge(replacedDir, heldDir string) error {
	n, err := countFiles(replacedDir)
	if err == nil && n > 0 {
		err = fmt.Errorf("%d replaced mail configuration file(s) in %s: move what you still need and delete them", n, replacedDir)
	}
	return errors.Join(err, heldMailBlocksPurge(heldDir))
}

func countFiles(path string) (int, error) {
	return walkMailTree(path, false)
}

func removeEmptyMailTree(path string) error {
	_, err := walkMailTree(path, true)
	return err
}

// Only rmdir may remove a Maildir or backup directory. A delivery can
// arrive after the initial check, even with the daemon stopped.
func walkMailTree(path string, remove bool) (int, error) {
	parent, err := safepath.OpenDirNoFollow(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = parent.Close() }()
	n, err := visitMailDir(parent, filepath.Base(path), remove)
	if err != nil {
		return n, fmt.Errorf("%s: %w", path, err)
	}
	return n, nil
}

func visitMailDir(parent *safepath.Dir, name string, remove bool) (int, error) {
	dir, err := parent.Walk(name)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			n++
			continue
		}
		count, err := visitMailDir(dir, e.Name(), remove)
		if err != nil {
			return 0, err
		}
		n += count
	}
	if remove {
		return n, parent.RemoveDir(name)
	}
	return n, nil
}

func (m mailState) purge() error {
	for _, path := range []string{filepath.Dir(m.held), m.replaced} {
		if err := removeEmptyMailTree(path); err != nil {
			return err
		}
	}
	if err := m.purgeGuard(); err != nil {
		return err
	}
	if err := purgeLookup(m.lookup); err != nil {
		return err
	}
	if err := os.RemoveAll(m.learning); err != nil {
		return err
	}
	return removeEmptyMailTree(filepath.Dir(m.replaced))
}

func purgeLookup(path string) error {
	parent := filepath.Dir(path)
	dir, err := safepath.OpenDirNoFollow(parent)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Remove(filepath.Base(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return removeEmptyMailTree(parent)
}
