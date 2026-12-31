package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/antispam/learn"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
	csmstore "github.com/pidginhost/csm/internal/store"
	"golang.org/x/sys/unix"
)

const maxRestoreManifestSize = 64 << 10

var renameRestorePath = os.Rename

// RestoreBackupArchive validates and stages the complete archive before it
// atomically replaces destination paths. If a replacement fails, earlier
// replacements are rolled back. The guarded CLI entry point is responsible
// for proving the daemon is stopped before calling this lower-level helper.
//
// Defends against path traversal and planted symlinks: archive entries
// with `../` components or absolute paths are rejected, and existing
// symlinks under the configured destination trees are not followed.
func RestoreBackupArchive(archive string, dst BackupSources) (err error) {
	maxBytes, err := backupArchiveLimit(dst.MaxBytes)
	if err != nil {
		return err
	}
	if dst.StateDir != "" {
		// Follow only the operator's configured root. Every staged name
		// below it is still checked for links.
		if resolved, resolveErr := filepath.EvalSymlinks(dst.StateDir); resolveErr == nil {
			dst.StateDir = resolved
		} else if !os.IsNotExist(resolveErr) {
			return resolveErr
		}
		if csmstore.ReplaceListSaved(dst.StateDir) {
			if err = csmstore.FinishReplaceList(dst.StateDir); err != nil {
				return err
			}
		}
	}
	stageRoot, err := restoreStagingRoot(dst)
	if err != nil {
		return fmt.Errorf("creating restore staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageRoot) }()
	staged, err := extractBackupArchive(archive, stageRoot, maxBytes)
	if err != nil {
		return err
	}
	stagedDB := filepath.Join(stageRoot, "state", "csm.db")
	if _, statErr := os.Stat(stagedDB); statErr == nil {
		if err := csmstore.DisarmFirewallRollbackSnapshot(stagedDB); err != nil {
			return fmt.Errorf("disarming restored firewall rollback: %w", err)
		}
		if err := csmstore.DisarmLoginStandingSnapshot(stagedDB); err != nil {
			return fmt.Errorf("disarming restored login standing: %w", err)
		}
		if err := csmstore.DisarmWebUIMFASnapshot(stagedDB); err != nil {
			return fmt.Errorf("disarming restored MFA enrollments: %w", err)
		}
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("inspecting restored state database: %w", statErr)
	}
	if staged.hasState && dst.StateDir != "" {
		if !dst.Force {
			if err := csmstore.CheckLedgerRestore(stagedDB, filepath.Join(dst.StateDir, "csm.db")); err != nil {
				return err
			}
		}
		rows, err := csmstore.PrepareFirewallRestore(filepath.Join(stageRoot, "state"), stagedDB, dst.StateDir)
		if err != nil {
			return fmt.Errorf("checking the restored firewall state: %w", err)
		}
		if !rows {
			staged.keepFirewall, err = csmstore.HasFirewallState(dst.StateDir)
			if err != nil {
				return fmt.Errorf("checking the existing firewall state: %w", err)
			}
		}
	}
	if staged.hasLearning && !staged.hasState && dst.StateDir != "" {
		if err := stageLearningOnlyDatabase(stageRoot, dst.StateDir); err != nil {
			return err
		}
		staged.learningDBOnly = true
	}
	if staged.hasState || staged.learningDBOnly {
		if err := markRestoredLearning(filepath.Join(stageRoot, "state"), staged.hasLearning); err != nil {
			return err
		}
	}
	if err := commitBackupRestore(staged, dst); err != nil {
		return err
	}
	return nil
}

// A learning-only archive must hold the existing ledger in the same
// replacement transaction as the keys, without replacing unrelated state.
//
// #nosec G703 -- source is the fixed csm.db name in the operator's state
// directory; the rename only installs a private copy beneath stageRoot.
func stageLearningOnlyDatabase(stageRoot, stateDir string) error {
	source := filepath.Join(stateDir, "csm.db")
	info, err := os.Lstat(source)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("existing state database is not a regular file")
	}
	target := filepath.Join(stageRoot, "state", "csm.db")
	prepared, err := prepareRestoreReplacement(source, target, false)
	if err != nil {
		return err
	}
	// Check the bytes bbolt will open, including any damage from the copy.
	if err := csmstore.VerifyDatabase(prepared); err != nil {
		return fmt.Errorf("existing state database: %w", err)
	}
	return os.Rename(prepared, target)
}

// markRestoredLearning holds restored learning state: a
// restored ledger or key set waits for the operator's confirmation before
// the learner resumes it.
func markRestoredLearning(stateDir string, restoredKeys bool) error {
	if !restoredKeys {
		present, err := csmstore.LearningStatePresent(filepath.Join(stateDir, "csm.db"))
		if err != nil {
			return fmt.Errorf("inspecting restored learning state: %w", err)
		}
		if !present {
			return nil
		}
	}
	db, err := csmstore.Open(stateDir)
	if err != nil {
		return fmt.Errorf("opening the restored state database to hold learning: %w", err)
	}
	err = learn.Open(db).MarkDeclaredRestore(time.Now())
	if closeErr := db.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("holding restored learning state: %w", err)
	}
	return nil
}

// restoreStagingRoot creates the staging directory next to the state
// directory's parent, so the final rename onto the destination stays on
// one filesystem. os.TempDir() is often a small tmpfs on another device:
// a multi-GB extraction there filled it, and the rename failed with EXDEV.
// Without a state directory the system temp dir is the only option.
func restoreStagingRoot(dst BackupSources) (string, error) {
	if dst.StateDir != "" {
		parent := filepath.Dir(filepath.Clean(dst.StateDir))
		info, err := os.Lstat(parent)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("state directory parent is a symlink: %s", parent)
		}
		if err == nil && info.IsDir() {
			return os.MkdirTemp(parent, ".csm-restore-*")
		}
	}
	return os.MkdirTemp("", "csm-restore-*")
}

type stagedBackupRestore struct {
	root           string
	hasConfig      bool
	hasConf        bool
	hasState       bool
	hasLearning    bool
	learningDBOnly bool
	keepFirewall   bool
}

// learningArchiveDir holds the antispam learning keys and anchors in a
// backup; stagedLearningDir is its staging name.
const (
	learningArchiveDir = "antispam/learning"
	stagedLearningDir  = "antispam-learning"
)

func extractBackupArchive(archive, stageRoot string, maxBytes int64) (_ stagedBackupRestore, err error) {
	staged := stagedBackupRestore{root: stageRoot}
	f, err := os.Open(archive) // #nosec G304 G703 -- operator-supplied archive path.
	if err != nil {
		return staged, err
	}
	defer f.Close()
	compressed := bufio.NewReader(f)
	gr, err := gzip.NewReader(compressed)
	if err != nil {
		return staged, err
	}
	// ByteReader input and single-member mode leave trailing compressed data
	// available for validation instead of silently consuming another member.
	gr.Multistream(false)
	defer func() {
		if closeErr := gr.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()
	budget := &backupSizeReader{LimitedReader: io.LimitedReader{R: gr, N: maxBytes}}
	tr := tar.NewReader(budget)
	seen := make(map[string]struct{})
	manifestSeen := false
	for {
		hdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			if !manifestSeen {
				return staged, errors.New("backup manifest is missing")
			}
			return staged, verifyBackupArchiveEnd(gr, compressed)
		}
		if nextErr != nil {
			return staged, nextErr
		}

		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			continue
		}
		if hdr.Typeflag == tar.TypeReg && (hdr.Size < 0 || hdr.Size > budget.N) {
			return staged, fmt.Errorf("rejecting archive entry %q with size %d: %w", hdr.Name, hdr.Size, errBackupSizeLimit)
		}

		// Defense in depth: reject path traversal before cleaning so
		// conf.d/../escaped does not collapse into a harmless-looking name.
		rawName := filepath.ToSlash(hdr.Name)
		if unsafeArchiveName(rawName) {
			return staged, fmt.Errorf("rejecting archive entry with unsafe path: %q", hdr.Name)
		}
		clean := path.Clean(rawName)
		if _, exists := seen[clean]; exists {
			return staged, fmt.Errorf("rejecting duplicate archive entry: %q", hdr.Name)
		}
		seen[clean] = struct{}{}
		if csmstore.IsStateDBLeftover(clean) || isTransientBackupStateEntry(clean) {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			switch clean {
			case "conf.d":
				staged.hasConf = true
				if mkdirErr := os.MkdirAll(filepath.Join(stageRoot, "conf.d"), 0o700); mkdirErr != nil {
					return staged, mkdirErr
				}
			case "state":
				staged.hasState = true
				if mkdirErr := os.MkdirAll(filepath.Join(stageRoot, "state"), 0o700); mkdirErr != nil {
					return staged, mkdirErr
				}
			case learningArchiveDir:
				staged.hasLearning = true
				if mkdirErr := os.MkdirAll(filepath.Join(stageRoot, stagedLearningDir), 0o700); mkdirErr != nil {
					return staged, mkdirErr
				}
			}
			continue
		}
		var target, anchor string
		switch {
		case clean == "csm.yaml":
			target = filepath.Join(stageRoot, "csm.yaml")
			anchor = stageRoot
			staged.hasConfig = true
		case strings.HasPrefix(clean, "conf.d/"):
			anchor = filepath.Join(stageRoot, "conf.d")
			target = filepath.Join(anchor, strings.TrimPrefix(clean, "conf.d/"))
			staged.hasConf = true
		case strings.HasPrefix(clean, "state/"):
			anchor = filepath.Join(stageRoot, "state")
			target = filepath.Join(anchor, strings.TrimPrefix(clean, "state/"))
			staged.hasState = true
		case strings.HasPrefix(clean, learningArchiveDir+"/"):
			anchor = filepath.Join(stageRoot, stagedLearningDir)
			target = filepath.Join(anchor, strings.TrimPrefix(clean, learningArchiveDir+"/"))
			staged.hasLearning = true
		case clean == "manifest.txt":
			if hdr.Size > maxRestoreManifestSize {
				return staged, fmt.Errorf("backup manifest exceeds %d bytes", maxRestoreManifestSize)
			}
			manifest := make([]byte, hdr.Size)
			if _, readErr := io.ReadFull(tr, manifest); readErr != nil {
				return staged, fmt.Errorf("reading backup manifest: %w", readErr)
			}
			if !validBackupManifest(manifest) {
				return staged, errors.New("unsupported or invalid backup manifest")
			}
			manifestSeen = true
			continue
		default:
			continue // unknown entries skipped
		}

		if err := requireBackupSpace(stageRoot, hdr.Size); err != nil {
			return staged, err
		}
		out, err := openRestoreTarget(anchor, target)
		if err != nil {
			return staged, fmt.Errorf("rejecting archive entry %q: %w", hdr.Name, err)
		}
		if _, copyErr := io.CopyN(out, tr, hdr.Size); copyErr != nil {
			if closeErr := out.Close(); closeErr != nil {
				return staged, fmt.Errorf("%w (also: close %s: %v)", copyErr, target, closeErr)
			}
			return staged, copyErr
		}
		if closeErr := out.Close(); closeErr != nil {
			return staged, closeErr
		}
	}
}

func verifyBackupArchiveEnd(gr *gzip.Reader, compressed *bufio.Reader) error {
	// Tar EOF precedes the gzip trailer. Reading to gzip EOF checks its CRC
	// and length; one extra byte is enough to reject unsupported tar padding.
	if n, err := io.CopyN(io.Discard, gr, 1); n != 0 {
		return errors.New("backup contains data after tar end")
	} else if err != io.EOF {
		return fmt.Errorf("validating backup gzip trailer: %w", err)
	}
	if _, err := compressed.ReadByte(); err == nil {
		return errors.New("backup contains trailing compressed data or another gzip member")
	} else if err != io.EOF {
		return fmt.Errorf("checking backup compressed end: %w", err)
	}
	return nil
}

func isTransientBackupStateEntry(name string) bool {
	rel, ok := strings.CutPrefix(name, "state/")
	if !ok {
		return false
	}
	if rel == daemonStateLockFileName || rel == "exports" || strings.HasPrefix(rel, "exports/") {
		return true
	}
	for _, transient := range daemonStateTransientPaths {
		if rel == transient {
			return true
		}
	}
	return false
}

func validBackupManifest(manifest []byte) bool {
	for _, line := range strings.Split(string(manifest), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && key == "schema" && value == "1" {
			return true
		}
	}
	return false
}

type restoreReplacement struct {
	prepared   string
	target     string
	backup     string // where an existing target goes, empty without one
	begun      bool
	hadOld     bool
	deleteOnly bool
	keepOld    bool
}

func commitBackupRestore(staged stagedBackupRestore, dst BackupSources) error {
	if dst.StateDir != "" {
		var err error // the list of renames needs full paths
		if dst.StateDir, err = filepath.Abs(dst.StateDir); err != nil {
			return err
		}
	}
	type candidate struct {
		source     string
		target     string
		isDir      bool
		deleteOnly bool
		// keepOld moves the replaced target aside instead of deleting it.
		keepOld bool
	}
	var candidates []candidate
	if staged.hasConfig && dst.ConfigPath != "" {
		candidates = append(candidates, candidate{source: filepath.Join(staged.root, "csm.yaml"), target: dst.ConfigPath})
	}
	if staged.hasConf && dst.ConfDir != "" {
		candidates = append(candidates, candidate{source: filepath.Join(staged.root, "conf.d"), target: dst.ConfDir, isDir: true})
	}
	if staged.hasLearning && dst.LearningDir != "" {
		// The replaced keys and anchors stay until the operator approves
		// their privacy cleanup.
		candidates = append(candidates, candidate{source: filepath.Join(staged.root, stagedLearningDir), target: dst.LearningDir, isDir: true, keepOld: true})
	}
	// The state root was resolved before staging. Use the same names for
	// its siblings so they join the list even through a shared alias.
	// Keep the final component for rejectRestoreSymlinks to inspect.
	claimed := make(map[string]bool)
	for i, item := range candidates {
		parent, err := filepath.Abs(filepath.Dir(item.target))
		if err != nil {
			return err
		}
		if err = os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
		parent, err = filepath.EvalSymlinks(parent)
		if err != nil {
			return err
		}
		target := filepath.Join(parent, filepath.Base(item.target))
		if claimed[target] {
			return fmt.Errorf("multiple restore destinations at %s", target)
		}
		if dst.StateDir != "" && safepath.Within(target, dst.StateDir) {
			rel, err := filepath.Rel(dst.StateDir, target)
			if err != nil {
				return err
			}
			top, _, _ := strings.Cut(rel, "/")
			if top == "." || top == "csm.db" || top == "firewall" || isTransientBackupStateEntry("state/"+top) {
				return fmt.Errorf("restore destination %s overlaps reserved state", target)
			}
		}
		claimed[target] = true
		candidates[i].target = target
	}
	if staged.learningDBOnly {
		candidates = append(candidates, candidate{source: filepath.Join(staged.root, "state", "csm.db"), target: filepath.Join(dst.StateDir, "csm.db")})
	}
	if staged.hasState && dst.StateDir != "" {
		if err := rejectRestoreSymlinks(dst.StateDir); err != nil {
			return err
		}
		stateSource := filepath.Join(staged.root, "state")
		stagedEntries, err := os.ReadDir(stateSource)
		if err != nil {
			return err
		}
		for _, entry := range stagedEntries {
			// A configuration file under state can appear in both parts
			// of the archive. Moving it twice leaves a gap replay cannot
			// distinguish from a lost file. Use its dedicated entry.
			target := filepath.Join(dst.StateDir, entry.Name())
			if claimed[target] || staged.keepFirewall && entry.Name() == "firewall" {
				continue
			}
			claimed[target] = true
			candidates = append(candidates, candidate{
				source: filepath.Join(stateSource, entry.Name()),
				target: target,
				isDir:  entry.IsDir(),
			})
		}
		targetEntries, err := os.ReadDir(dst.StateDir) // #nosec G304 -- operator-configured state directory.
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		for _, entry := range targetEntries {
			if entry.Name() == daemonStateLockFileName || staged.keepFirewall && entry.Name() == "firewall" {
				continue
			}
			target := filepath.Join(dst.StateDir, entry.Name())
			if !claimed[target] {
				candidates = append(candidates, candidate{target: target, deleteOnly: true})
			}
		}
	}

	replacements := make([]restoreReplacement, 0, len(candidates))
	unfinished := false
	defer func() {
		for _, replacement := range replacements {
			if replacement.prepared != "" && !unfinished {
				_ = os.RemoveAll(replacement.prepared)
			}
		}
	}()
	for _, item := range candidates {
		if err := rejectRestoreSymlinks(item.target); err != nil {
			return err
		}
		prepared := ""
		if !item.deleteOnly {
			var err error
			prepared, err = prepareRestoreReplacement(item.source, item.target, item.isDir)
			if err != nil {
				return err
			}
		}
		replacements = append(replacements, restoreReplacement{prepared: prepared, target: item.target, deleteOnly: item.deleteOnly, keepOld: item.keepOld})
	}
	for i := range replacements {
		if err := replacements[i].reserve(); err != nil {
			return err
		}
	}
	// From here a restore that is killed finishes at the next start: the
	// databases of two archives must never run together.
	listDir := ""
	if staged.hasState || staged.learningDBOnly {
		listDir = dst.StateDir
	}
	listed := false
	for i := range replacements {
		if !listed && replacements[i].listed(listDir) {
			// A panic can unwind this function after the list is visible.
			// From now on only a completed undo may discard prepared files.
			unfinished = true
			if err := csmstore.SaveReplaceList(listDir, restoreSteps(replacements, listDir)); err != nil {
				if unfinished = csmstore.ReplaceListSaved(listDir); unfinished {
					return errors.Join(errRestoreNotUndone, err)
				}
				return errors.Join(err, rollbackRestoreReplacements(replacements[:i]))
			}
			listed = true
		}
		if err := replacements[i].install(); err != nil {
			undoErr := undoRestore(replacements[:i+1], listDir, listed)
			unfinished = errors.Is(undoErr, errRestoreNotUndone)
			return errors.Join(err, undoErr)
		}
	}
	for _, replacement := range replacements {
		if replacement.hadOld && !replacement.keepOld {
			if err := os.RemoveAll(replacement.backup); err != nil {
				return fmt.Errorf("removing previous restore target %s: %w", replacement.backup, err)
			}
			if err := syncParentDir(filepath.Dir(replacement.target)); err != nil {
				return err
			}
		}
	}
	if listed {
		return csmstore.DropReplaceList(listDir)
	}
	return nil
}

// reserve names the place an existing target moves to, before any changes.
func (r *restoreReplacement) reserve() error {
	switch _, err := os.Lstat(r.target); {
	case os.IsNotExist(err):
		return nil
	case err != nil:
		return fmt.Errorf("inspecting restore target %s: %w", r.target, err)
	}
	pattern := ".csm-restore-old-*"
	if r.keepOld {
		pattern = filepath.Base(r.target) + ".old-" + time.Now().UTC().Format("20060102T150405Z") + "-*"
	}
	backup, err := reserveRestorePath(filepath.Dir(r.target), pattern)
	r.backup = backup
	return err
}

// install moves an existing target aside and puts the prepared one in place.
// begun tells the rollback that the target is no longer the old one.
func (r *restoreReplacement) install() error {
	if r.backup != "" {
		if err := renameRestorePath(r.target, r.backup); err != nil {
			return fmt.Errorf("staging existing restore target %s: %w", r.target, err)
		}
		r.hadOld = true
	}
	r.begun = true
	if !r.deleteOnly {
		if err := renameRestorePath(r.prepared, r.target); err != nil {
			return fmt.Errorf("installing restore target %s: %w", r.target, err)
		}
	}
	if err := syncParentDir(filepath.Dir(r.target)); err != nil {
		return fmt.Errorf("syncing restore target %s: %w", r.target, err)
	}
	return nil
}

// listed reports whether the list in the state directory may name the target.
func (r *restoreReplacement) listed(stateDir string) bool {
	return stateDir != "" && safepath.Within(r.target, filepath.Dir(stateDir))
}

// restoreSteps finishes the restore from any point of the loop above.
func restoreSteps(replacements []restoreReplacement, stateDir string) []csmstore.ReplaceStep {
	var steps, old []csmstore.ReplaceStep
	for i := range replacements {
		r := &replacements[i]
		if !r.listed(stateDir) {
			continue
		}
		step := csmstore.ReplaceStep{To: r.target}
		if !r.deleteOnly {
			step.From = filepath.Base(r.prepared)
		}
		if r.keepOld && r.backup != "" {
			step.Keep = filepath.Base(r.backup)
		} else if r.backup != "" {
			old = append(old, csmstore.ReplaceStep{To: r.backup})
		}
		steps = append(steps, step)
	}
	return append(steps, old...)
}

// errRestoreNotUndone leaves the restore to the next start, with every file it
// needs in place.
var errRestoreNotUndone = errors.New("the restore could not be undone; the next start of CSM completes it")

// undoRestore puts every begun target back. If it is killed or fails, the next
// start goes on with putting them back, not with the restore.
func undoRestore(replacements []restoreReplacement, stateDir string, listed bool) error {
	if !listed {
		return rollbackRestoreReplacements(replacements)
	}
	var steps []csmstore.ReplaceStep
	for i := range replacements {
		if r := &replacements[i]; r.begun && r.listed(stateDir) {
			step := csmstore.ReplaceStep{To: r.target}
			if r.hadOld {
				step.From = filepath.Base(r.backup)
			}
			steps = append(steps, step)
		}
	}
	// If we cannot publish the undo, the forward list is the only
	// durable way to finish. Do not consume files needed by either list.
	if err := csmstore.SaveReplaceList(stateDir, steps); err != nil {
		return errors.Join(errRestoreNotUndone, err)
	}
	if err := rollbackRestoreReplacements(replacements); err != nil {
		return err
	}
	return csmstore.DropReplaceList(stateDir)
}

// #nosec G703 -- source is private staging or the stopped daemon's fixed
// database path. target is an operator-selected restore destination; writes
// and cleanup here use only private temporary paths created beside it.
func prepareRestoreReplacement(source, target string, isDir bool) (string, error) {
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", fmt.Errorf("creating restore parent %s: %w", parent, err)
	}
	if isDir {
		prepared, err := os.MkdirTemp(parent, ".csm-restore-new-*")
		if err != nil {
			return "", err
		}
		if err := copyRestoreTree(source, prepared); err != nil {
			_ = os.RemoveAll(prepared)
			return "", err
		}
		return prepared, nil
	}

	// #nosec G304 -- source is private restore staging or the fixed live
	// csm.db path, read only while the daemon is stopped.
	in, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return "", err
	}
	if spaceErr := requireBackupSpace(parent, info.Size()); spaceErr != nil {
		return "", spaceErr
	}
	out, err := os.CreateTemp(parent, ".csm-restore-new-*")
	if err != nil {
		return "", err
	}
	prepared := out.Name()
	ok := false
	defer func() {
		_ = out.Close()
		if !ok {
			_ = os.Remove(prepared)
		}
	}()
	if err := out.Chmod(0o600); err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		return "", err
	}
	if err := out.Sync(); err != nil {
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	ok = true
	return prepared, nil
}

// #nosec G304 G703 -- source and target are private sibling staging
// directories created by the restore command. Archive members are read
// through os.OpenRoot so a crafted entry cannot escape source, every
// destination is filepath.Rel-joined under target, symlinks are rejected
// outright and files are created with O_EXCL.
func copyRestoreTree(source, target string) error {
	sourceRoot, err := os.OpenRoot(source)
	if err != nil {
		return err
	}
	defer func() { _ = sourceRoot.Close() }()
	return filepath.Walk(source, func(current string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, current)
		if err != nil {
			return err
		}
		destination := filepath.Join(target, rel)
		if info.IsDir() {
			return os.MkdirAll(destination, 0o700)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("restore staging contains symlink %s", current)
		}
		if spaceErr := requireBackupSpace(filepath.Dir(destination), info.Size()); spaceErr != nil {
			return spaceErr
		}
		in, err := sourceRoot.Open(rel)
		if err != nil {
			return err
		}
		out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			_ = in.Close()
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeInErr := in.Close()
		syncOutErr := out.Sync()
		closeOutErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeInErr != nil {
			return closeInErr
		}
		if syncOutErr != nil {
			return syncOutErr
		}
		return closeOutErr
	})
}

func rejectRestoreSymlinks(target string) error {
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspecting restore target %s: %w", target, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("rejecting symlinked restore target %s", target)
	}
	if !info.IsDir() {
		return nil
	}
	return filepath.Walk(target, func(current string, currentInfo os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if currentInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("rejecting symlink beneath restore target: %s", current)
		}
		return nil
	})
}

func reserveRestorePath(parent, pattern string) (string, error) {
	reserved, err := os.CreateTemp(parent, pattern)
	if err != nil {
		return "", err
	}
	name := reserved.Name()
	if err := reserved.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	if err := os.Remove(name); err != nil {
		return "", err
	}
	return name, nil
}

func rollbackRestoreReplacements(replacements []restoreReplacement) error {
	var rollbackErr error
	for i := len(replacements) - 1; i >= 0; i-- {
		replacement := replacements[i]
		if !replacement.begun {
			continue
		}
		if err := os.RemoveAll(replacement.target); err != nil {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("removing restored target %s during rollback: %w", replacement.target, err))
			continue
		}
		if replacement.hadOld {
			if err := renameRestorePath(replacement.backup, replacement.target); err != nil {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restoring previous target %s during rollback: %w", replacement.target, err))
				continue
			}
		}
		if err := syncParentDir(filepath.Dir(replacement.target)); err != nil {
			rollbackErr = errors.Join(rollbackErr, err)
		}
	}
	return rollbackErr
}

// openRestoreTarget creates missing directories under anchor and opens target
// through pinned directory descriptors, so a symlink swap under anchor cannot
// redirect the final write outside the configured restore tree.
func openRestoreTarget(anchor, target string) (*os.File, error) {
	if anchor == "" {
		return nil, fmt.Errorf("anchor unset for %q", target)
	}
	rel, err := filepath.Rel(anchor, target)
	if err != nil {
		return nil, fmt.Errorf("relative path: %w", err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("target %q escapes anchor %q", target, anchor)
	}
	dirRel, fileName := filepath.Split(rel)
	if fileName == "" || fileName == "." || fileName == ".." {
		return nil, fmt.Errorf("invalid target filename %q", target)
	}

	if mkdirErr := os.MkdirAll(anchor, 0o700); mkdirErr != nil {
		return nil, mkdirErr
	}
	dirFD, err := unix.Open(anchor, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open anchor %s: %w", anchor, err)
	}
	defer func() {
		if dirFD >= 0 {
			_ = unix.Close(dirFD)
		}
	}()

	for _, seg := range strings.Split(filepath.ToSlash(dirRel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, fmt.Errorf("invalid parent component in %q", target)
		}
		nextFD, childErr := openRestoreChildDir(dirFD, seg)
		if childErr != nil {
			return nil, childErr
		}
		_ = unix.Close(dirFD)
		dirFD = nextFD
	}

	fd, err := unix.Openat(dirFD, fileName, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open target %s: %w", target, err)
	}
	// #nosec G115 -- unix.Openat returns a non-negative fd on success; err
	// already checked above so the int->uintptr conversion cannot truncate.
	return os.NewFile(uintptr(fd), target), nil
}

func openRestoreChildDir(parentFD int, name string) (int, error) {
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		return fd, nil
	}
	if err != unix.ENOENT {
		return -1, fmt.Errorf("open directory %s: %w", name, err)
	}
	if mkdirErr := unix.Mkdirat(parentFD, name, 0o700); mkdirErr != nil && mkdirErr != unix.EEXIST {
		return -1, fmt.Errorf("create directory %s: %w", name, mkdirErr)
	}
	fd, err = unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open directory %s: %w", name, err)
	}
	return fd, nil
}

func unsafeArchiveName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") {
		return true
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// errRestoreDaemonLive mirrors `csm store import`'s refusal: bbolt's
// flock is advisory, so O_TRUNC-extracting state/csm.db under a live
// daemon corrupts both the mmap'd live state and the restored copy.
var errRestoreDaemonLive = errors.New("daemon is running; stop it first (systemctl stop csm)")

// restoreBackupArchiveGuarded refuses while the daemon is live -- before
// archive extraction touches any restored payload -- then extracts.
func restoreBackupArchiveGuarded(archive string, dst BackupSources) error {
	if isDaemonLive() {
		return errRestoreDaemonLive
	}
	stateLock, err := acquireStoppedDaemonStateLock(dst.StateDir)
	if err != nil {
		return err
	}
	if stateLock != nil {
		defer stateLock.Release()
	}
	if isDaemonLive() {
		return errRestoreDaemonLive
	}
	return RestoreBackupArchive(archive, dst)
}

// acquireStoppedDaemonStateLock closes the daemon-starting race that a
// socket-only check misses: the daemon takes this lock before it opens bbolt
// or binds the control socket.
func acquireStoppedDaemonStateLock(stateDir string) (*state.LockFile, error) {
	if stateDir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state dir %q: %w", stateDir, err)
	}
	stateLock, err := state.AcquireLock(stateDir)
	if unfinished := (*state.UnfinishedRestoreError)(nil); errors.As(err, &unfinished) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: state lock: %v", errRestoreDaemonLive, err)
	}
	return stateLock, nil
}

func runRestore() {
	archive, maxBytes, force, err := parseBackupRestoreArgs(os.Args[2:], true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm restore: %v\nUsage: csm restore <archive.tar.gz> [--max-bytes <bytes>] [--force]\n", err)
		os.Exit(1)
	}

	cfg, err := tryLoadConfigLite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm restore: %v\n", err)
		os.Exit(1)
	}
	dst := BackupSources{
		ConfigPath:  cfg.ConfigFile,
		ConfDir:     cfg.ConfigDir,
		StateDir:    cfg.StatePath,
		LearningDir: antispam.DefaultLearningDir,
		MaxBytes:    maxBytes,
		Force:       force,
	}
	if err := restoreBackupArchiveGuarded(archive, dst); err != nil {
		// Keep the refusal wording aligned with `csm store import`.
		if errors.Is(err, errRestoreDaemonLive) {
			fmt.Fprintf(os.Stderr, "csm restore: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "restore failed: %v\n", err)
		}
		os.Exit(1)
	}
	fmt.Printf("restored from %s - start daemon: systemctl start csm.service\n", archive)
}
