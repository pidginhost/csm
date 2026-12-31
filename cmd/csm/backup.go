package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/safepath"
	csmstore "github.com/pidginhost/csm/internal/store"
	"golang.org/x/sys/unix"
)

const daemonStateLockFileName = "csm.lock"

// Where this host's logs were read to: nothing on another host, and old
// lines again after a later restore on this one.
var daemonStateTransientPaths = append([]string{"log-positions"}, csmstore.TransientStatePaths...)

var errBackupDaemonLive = errors.New("daemon is running; stop it first (systemctl stop csm)")

// BackupSources lists backup inputs or restore destinations and their shared
// uncompressed tar size budget. MaxBytes zero selects the default budget.
type BackupSources struct {
	ConfigPath string // main csm.yaml path
	ConfDir    string // /etc/csm/conf.d/
	StateDir   string // /var/lib/csm/state/
	// LearningDir holds the antispam learning keys and anchor messages,
	// part of the learning bundle with the ledger in the state database.
	LearningDir string
	MaxBytes    int64
	// Force lets restore put a ledger behind this host's live one.
	Force bool
}

// WriteBackupArchive bundles every source path into a tar+gzip file at out.
// The caller must prevent concurrent state writes while this function runs.
// Empty or non-existent source paths are skipped silently.
func WriteBackupArchive(out string, src BackupSources) (err error) {
	maxBytes, err := backupArchiveLimit(src.MaxBytes)
	if err != nil {
		return err
	}
	outAbs, err := filepath.Abs(out)
	if err != nil {
		return fmt.Errorf("resolving output path: %w", err)
	}
	if src.ConfigPath != "" {
		cfgAbs, cfgErr := filepath.Abs(src.ConfigPath)
		if cfgErr != nil {
			return fmt.Errorf("resolving config path: %w", cfgErr)
		}
		if outAbs == cfgAbs {
			return fmt.Errorf("backup output must not overwrite config file: %s", out)
		}
	}

	var journal os.FileInfo
	if src.StateDir != "" {
		journal, err = csmstore.ArchiveJournalSource(src.StateDir, outAbs)
		if err != nil {
			return fmt.Errorf("checking the firewall journal: %w", err)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(outAbs), ".csm-backup-*.tmp") // #nosec G304 G703 -- operator-supplied backup destination directory.
	if err != nil {
		return fmt.Errorf("creating backup: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		// #nosec G703 -- removes only the private filename returned by CreateTemp above.
		_ = os.Remove(tmpPath)
	}()
	if chmodErr := tmp.Chmod(0o600); chmodErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("setting backup permissions: %w", chmodErr)
	}
	fileClosed := false
	defer func() {
		if !fileClosed {
			if closeErr := tmp.Close(); err == nil && closeErr != nil {
				err = fmt.Errorf("closing backup: %w", closeErr)
			}
		}
	}()
	gw := gzip.NewWriter(tmp)
	tw := tar.NewWriter(&backupSizeWriter{w: gw, remaining: maxBytes})
	writersClosed := false
	defer func() {
		if !writersClosed {
			_ = tw.Close()
			_ = gw.Close()
		}
	}()

	exclude := []string{outAbs, tmpPath}
	if journal != nil {
		exclude = append(exclude, filepath.Join(src.StateDir, csmstore.FirewallJournalPath))
		for _, file := range []string{src.ConfigPath, filepath.Join(src.StateDir, "csm.db")} {
			if file == "" {
				continue
			}
			info, statErr := os.Stat(file)
			if os.IsNotExist(statErr) {
				continue
			}
			if statErr != nil {
				return statErr
			}
			if os.SameFile(info, journal) {
				return fmt.Errorf("backup source %s is the live firewall journal", file)
			}
		}
	}
	if src.ConfigPath != "" {
		if err := addFile(tw, src.ConfigPath, "csm.yaml"); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if src.ConfDir != "" {
		if err := addDir(tw, src.ConfDir, "conf.d", exclude); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if src.StateDir != "" {
		stateDBSnapshot, snapshotErr := disarmedStateDBSnapshot(filepath.Join(src.StateDir, "csm.db"), filepath.Dir(outAbs), maxBytes)
		if snapshotErr != nil && !os.IsNotExist(snapshotErr) {
			return snapshotErr
		}
		if stateDBSnapshot != "" {
			defer func() {
				// #nosec G703 -- disarmedStateDBSnapshot returns its own CreateTemp filename.
				_ = os.Remove(stateDBSnapshot)
			}()
		}
		stage := tmpPath + ".journal"
		// #nosec G703 -- a fixed suffix on the private temporary file created above.
		if err := os.Mkdir(stage, 0o700); err != nil {
			return fmt.Errorf("copying the firewall state: %w", err)
		}
		defer func() {
			// #nosec G703 -- a fixed suffix on the private temporary file created above.
			_ = os.RemoveAll(stage)
		}()
		firewallCopy := filepath.Join(stage, "firewall")
		// #nosec G703 -- fixed child of the private directory just created beside the archive.
		if err := os.Mkdir(firewallCopy, 0o700); err != nil {
			return err
		}
		if err := csmstore.CopyFirewallFiles(src.StateDir, firewallCopy, func(size int64) error {
			if size > maxBytes {
				return errBackupSizeLimit
			}
			return requireBackupSpace(filepath.Dir(outAbs), size)
		}); err != nil {
			return fmt.Errorf("copying the firewall state: %w", err)
		}
		if err := csmstore.SettleArchiveFirewall(stage, stateDBSnapshot); err != nil {
			return fmt.Errorf("checking the firewall snapshot: %w", err)
		}
		skip := append([]string{"csm.db", "firewall/clock_reset.json", daemonStateLockFileName, "exports"}, daemonStateTransientPaths...)
		for _, name := range csmstore.FirewallFiles {
			skip = append(skip, "firewall/"+name)
		}
		if stateDBSnapshot != "" {
			exclude = append(exclude, stateDBSnapshot)
		}
		if err := addDir(tw, src.StateDir, "state", exclude, skip...); err != nil && !os.IsNotExist(err) {
			return err
		}
		if stateDBSnapshot != "" {
			if err := addFile(tw, stateDBSnapshot, "state/csm.db"); err != nil {
				return err
			}
		}
		for _, name := range csmstore.FirewallFiles {
			if err := addFile(tw, filepath.Join(firewallCopy, name), "state/firewall/"+name); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	if src.LearningDir != "" {
		if err := addDir(tw, src.LearningDir, learningArchiveDir, exclude); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	body := fmt.Sprintf("backup_ts=%s\nschema=1\n", time.Now().UTC().Format(time.RFC3339))
	if err := addBytes(tw, "manifest.txt", []byte(body)); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("closing tar: %w", err)
	}
	if err := gw.Close(); err != nil {
		return fmt.Errorf("closing gzip: %w", err)
	}
	writersClosed = true
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("syncing backup: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing backup: %w", err)
	}
	fileClosed = true
	// #nosec G703 -- outAbs is the operator-selected backup destination and
	// tmpPath is a same-directory private temporary file created above.
	if err := os.Rename(tmpPath, outAbs); err != nil {
		return fmt.Errorf("installing backup: %w", err)
	}
	return syncParentDir(filepath.Dir(outAbs))
}

// #nosec G304 G703 -- srcPath is the fixed csm.db name under the configured
// state directory, and the snapshot is a private temporary file this
// function creates under tempDir.
func disarmedStateDBSnapshot(srcPath, tempDir string, maxBytes int64) (_ string, err error) {
	in, err := os.OpenFile(srcPath, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	// A byte copy is only consistent while no bbolt writer has the file.
	// #nosec G115 -- an open descriptor fits in int.
	if err = unix.Flock(int(in.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return "", fmt.Errorf("locking the state database for backup: %w", err)
	}
	info, err := in.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("backup state database is not a regular file")
	}
	if info.Size() > maxBytes {
		return "", errBackupSizeLimit
	}
	if spaceErr := requireBackupSpace(tempDir, info.Size()); spaceErr != nil {
		return "", spaceErr
	}
	out, err := os.CreateTemp(tempDir, ".csm-backup-db-*.snap")
	if err != nil {
		return "", err
	}
	path := out.Name()
	ok := false
	defer func() {
		_ = out.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if err := out.Chmod(0o600); err != nil {
		return "", err
	}
	if _, err := io.CopyN(out, in, info.Size()); err != nil {
		return "", err
	}
	if err := out.Sync(); err != nil {
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	if err := csmstore.DisarmFirewallRollbackSnapshot(path); err != nil {
		return "", err
	}
	if err := csmstore.DisarmLoginStandingSnapshot(path); err != nil {
		return "", err
	}
	if err := csmstore.DisarmWebUIMFASnapshot(path); err != nil {
		return "", err
	}
	ok = true
	return path, nil
}

func addFile(tw *tar.Writer, path, name string) error {
	f, err := os.Open(path) // #nosec G304 G703 -- operator-supplied / programmatic walk
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if name != "state/csm.db" && csmstore.SkipArchiveInput(f, st.Size(), name) {
		if name == "state/"+csmstore.FirewallJournalPath {
			return errors.New("cannot archive the firewall journal snapshot")
		}
		return nil
	}
	if writeErr := tw.WriteHeader(&tar.Header{Name: name, Size: st.Size(), Mode: 0o600, ModTime: st.ModTime()}); writeErr != nil {
		return writeErr
	}
	_, err = io.Copy(tw, f)
	return err
}

func addBytes(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: 0o600, ModTime: time.Now()}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func addDir(tw *tar.Writer, dir, prefix string, excludePaths []string, skipRelPaths ...string) error {
	// Walk does not descend into a root that is a link.
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		if exists, rootErr := safepath.DirExists(dir); rootErr != nil || exists {
			// Callers skip a missing source, not one whose volume is not mounted.
			return fmt.Errorf("backup source %s cannot be followed: %v", dir, errors.Join(err, rootErr))
		}
		return err
	}
	dir = resolved
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("backup source %s is not a directory", dir)
	}
	if err := tw.WriteHeader(&tar.Header{Name: prefix + "/", Typeflag: tar.TypeDir, Mode: 0o700, ModTime: info.ModTime()}); err != nil {
		return err
	}
	skip := map[string]bool{}
	for _, name := range skipRelPaths {
		skip[name] = true
	}
	// Compared by identity: these paths may reach dir through a link.
	var excluded []os.FileInfo
	for _, name := range excludePaths {
		// #nosec G703 -- output path the operator names on the command line.
		if excludedInfo, statErr := os.Lstat(name); statErr == nil {
			excluded = append(excluded, excludedInfo)
		}
	}
	return filepath.Walk(dir, func(filePath string, info os.FileInfo, err error) error {
		if errors.Is(err, os.ErrNotExist) && filePath != dir {
			return nil
		}
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, filePath)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if skip[rel] || csmstore.IsStateDBLeftover(path.Join(prefix, rel)) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			fmt.Fprintf(os.Stderr, "backup: %s is a symlink and is not in the archive\n", path.Join(prefix, rel))
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		for _, e := range excluded {
			if os.SameFile(info, e) {
				return nil
			}
		}
		if err := addFile(tw, filePath, path.Join(prefix, rel)); !os.IsNotExist(err) {
			return err
		}
		return nil
	})
}

func writeBackupArchiveGuarded(out string, src BackupSources) error {
	if isDaemonLive() {
		return errBackupDaemonLive
	}
	stateLock, err := acquireStoppedDaemonStateLock(src.StateDir)
	if err != nil {
		if !errors.Is(err, errRestoreDaemonLive) {
			return err
		}
		return fmt.Errorf("%w: %v", errBackupDaemonLive, err)
	}
	if stateLock != nil {
		defer stateLock.Release()
	}
	if isDaemonLive() {
		return errBackupDaemonLive
	}
	return WriteBackupArchive(out, src)
}

func runBackup() {
	out, maxBytes, _, err := parseBackupRestoreArgs(os.Args[2:], false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm backup: %v\nUsage: csm backup <output.tar.gz> [--max-bytes <bytes>]\n", err)
		os.Exit(1)
	}
	cfg, err := tryLoadConfigLite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm backup: %v\n", err)
		os.Exit(1)
	}
	src := BackupSources{
		ConfigPath:  cfg.ConfigFile,
		ConfDir:     cfg.ConfigDir,
		StateDir:    cfg.StatePath,
		LearningDir: antispam.DefaultLearningDir,
		MaxBytes:    maxBytes,
	}
	if backupErr := writeBackupArchiveGuarded(out, src); backupErr != nil {
		fmt.Fprintf(os.Stderr, "backup failed: %v\n", backupErr)
		os.Exit(1)
	}
	// #nosec G703 -- operator-supplied backup destination; this stats the archive just written.
	st, err := os.Stat(out)
	if err != nil {
		fmt.Fprintf(os.Stderr, "backup written but stat failed: %v\n", err)
		return
	}
	fmt.Printf("backup written: %s (%d bytes)\n", out, st.Size())
}
