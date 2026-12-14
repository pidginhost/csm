package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/antispam/worker"
	"github.com/pidginhost/csm/internal/eximlock"
	"github.com/pidginhost/csm/internal/ipmap"
	"github.com/pidginhost/csm/internal/mailfwd/adapter"
	"github.com/pidginhost/csm/internal/platform"
)

// mailStateDirs hold the mail integrations' records, lookups, replaced
// originals and held forwards. A purge deletes them once both are reverted.
var mailStateDirs = []string{
	filepath.Dir(antispam.RecordPath),
	eximlock.Dir,
	filepath.Dir(adapter.QuarantineDir),
	filepath.Dir(ipmap.DefaultPath),
}

// revertMailIntegrations takes out the forward guard and the antispam
// integration through their own workers, which run this binary.
func revertMailIntegrations() error {
	// The daemon installs the forward guard on cPanel only.
	if platform.Detect().IsCPanel() {
		if err := adapter.NewEximServiceAdapter().Remove(); err != nil {
			return fmt.Errorf("forward guard: %w", err)
		}
	}
	// No record means nothing is applied, and removal needs a known mail
	// stack, which a host without mail does not have.
	if _, err := os.Lstat(antispam.RecordPath); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("antispam: %w", err)
	}
	result, err := worker.Run(context.Background(), antispam.UninstallRequest())
	if err != nil {
		return fmt.Errorf("antispam: %w", err)
	}
	if result.Busy {
		return errors.New("antispam: another CSM mail change holds the lock; try again")
	}
	if !result.OK {
		return fmt.Errorf("antispam: %s failed (rollback %s): %s", result.FailedStep, result.Rollback, result.Error)
	}
	return nil
}

// mailStateBlocksPurge names what a purge would delete that only the
// operator can decide about: copies of their replaced files, and forwarded
// mail still held.
func mailStateBlocksPurge(replacedDir, heldDir string) error {
	var problems []string
	for _, c := range []struct{ dir, format string }{
		{replacedDir, "%d replaced mail configuration file(s) in %s: move what you still need and delete them"},
		{heldDir, "%d held forwarded message(s) in %s: release or delete them"},
	} {
		n, err := countFiles(c.dir)
		if err != nil {
			return err
		}
		if n > 0 {
			problems = append(problems, fmt.Sprintf(c.format, n, c.dir))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// countFiles counts the non-directory entries under dir; a missing dir has none.
func countFiles(dir string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			n++
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	return n, err
}
