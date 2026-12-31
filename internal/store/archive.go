package store

import (
	"archive/tar"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

// openArchiveOutput creates path as a new file. An existing one is replaced,
// not written to: another account may own it or have it open. A second name of
// some other file is refused, it can belong to the state being archived. The
// owner is not checked, a network share can map root to another account.
func openArchiveOutput(path string, perm os.FileMode) (*os.File, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
			return nil, fmt.Errorf("%s exists and is a link or not a regular file", path)
		}
		err = os.Remove(path)
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	// #nosec G304 G703 -- operator-supplied export destination, created here.
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, perm)
}

func writeFileNoFollow(path string, data []byte, perm os.FileMode) (err error) {
	f, err := openArchiveOutput(path, perm)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// ArchiveSchemaVersion is the on-wire schema for backup archives. Bump
// when the manifest layout or contents shape changes incompatibly. Old
// CSM binaries refuse archives newer than the version they understand.
const ArchiveSchemaVersion = 1

// Standard entry names inside the tar.
const (
	manifestEntry      = "manifest.json"
	bboltSnapshotEntry = "bbolt.snapshot"
	stateEntryPrefix   = "state/"
	rulesEntryPrefix   = "rules/"
	stateLockFileName  = "csm.lock"
	firewallStatePath  = "firewall/" + firewallStateCopy
	firewallStateEntry = stateEntryPrefix + firewallStatePath
	journalEntry       = stateEntryPrefix + FirewallJournalPath
	clockResetPath     = "firewall/clock_reset.json"
)

// FirewallFiles are the files CopyFirewallFiles supplies to an archive.
var FirewallFiles = []string{firewallStateCopy, firewallLeaseCopy, FirewallJournalName}

// TransientStatePaths belong to one run of one host and are never archived.
// Older versions wrote the two copies under the .tmp names first.
var TransientStatePaths = append([]string{replaceListName, "firewall/" + firewallStateCopy + ".tmp", "firewall/" + firewallLeaseCopy + ".tmp"}, firewallWindowPaths...)

// An open confirmation window. It would put back the rows from before.
var firewallWindowPaths = []string{
	"firewall/confirm_pending",
	"firewall/rollback.nft",
	"firewall/rollback.nft.state.json",
	"firewall/rollback.nft.config.json",
	"firewall/rollback.nft.restored",
	"firewall/rollback.sh",
}

// Backup and export snapshots are created beside the output selected by the
// operator. That directory can itself be part of a later archive.
var (
	exportScratchName = regexp.MustCompile(`^(csm-export-bbolt-[0-9]+\.snap(\.journal)?|\.csm-journal-[A-Z2-7]{26,}|\.session-free-[0-9]+)$`)
	// atomicio's name for a file until it is complete.
	unfinishedName = regexp.MustCompile(`^\.(.+)\.[0-9]+\.tmp$`)
	dbScratchName  = regexp.MustCompile(`^(\.csm-backup-db-[0-9]+\.snap|\.csm-backup-[0-9]+\.tmp\.journal|\.csm-restore-(old|new)-[0-9]+|\.csm-restore-new-[A-Z2-7]{26})$`)
)

// IsExportScratch identifies temporary snapshots the scheduler can remove
// while holding the exclusive lock on its destination.
func IsExportScratch(name string) bool { return exportScratchName.MatchString(name) }

// IsExportScratchDir recognizes a private, interrupted firewall snapshot.
// Check every entry before the scheduler removes anything: a directory
// with an operator's files can also have the name of a snapshot.
func IsExportScratchDir(dir string) (bool, error) {
	name := filepath.Base(dir)
	if !IsExportScratch(name) || !strings.HasSuffix(name, ".snap.journal") {
		return false, nil
	}
	for _, path := range []string{dir, filepath.Join(dir, "firewall")} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) && path != dir {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if !info.IsDir() || info.Mode().Perm()&0o077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return false, nil
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return false, err
		}
		for _, e := range entries {
			if path == dir {
				if e.Name() != "firewall" || !e.IsDir() {
					return false, nil
				}
				continue
			}
			n := e.Name()
			known := slices.Contains(FirewallFiles, n) || n == filepath.Base(clockResetPath) ||
				IsExportScratch(n) || unfinishedStateFile("firewall/"+n)
			if !e.Type().IsRegular() || !known {
				return false, nil
			}
		}
	}
	return true, nil
}

// Only these paths are the outputs of CSM's atomic writers. A matching
// temporary name elsewhere can belong to the operator.
func unfinishedStateFile(path string) bool {
	dir, name := filepath.Split(path)
	match := unfinishedName.FindStringSubmatch(name)
	if match == nil {
		return false
	}
	switch original := dir + match[1]; original {
	case "state.json", replaceListName, firewallStatePath, "firewall/" + firewallLeaseCopy, clockResetPath:
		return true
	default:
		return slices.Contains(firewallWindowPaths, original)
	}
}

// IsStateDBLeftover identifies a CSM database preview or temporary copy,
// including files beneath a directory moved aside by restore.
func IsStateDBLeftover(rel string) bool {
	if path, state := strings.CutPrefix(rel, stateEntryPrefix); state && unfinishedStateFile(path) {
		return true
	}
	for part := range strings.SplitSeq(rel, "/") {
		if part == "csm.db.compact.tmp" || part == firewallCompactName || IsExportScratch(part) ||
			dbScratchName.MatchString(part) {
			return true
		}
	}
	return false
}

// Sentinel errors so callers can branch on the failure mode instead of
// matching strings.
var (
	ErrSchemaVersionTooNew = errors.New("archive schema version is newer than this binary supports")
	ErrPlatformMismatch    = errors.New("archive source platform does not match current host")
	ErrManifestMissing     = errors.New("archive does not contain manifest.json")
	ErrCorruptArchive      = errors.New("archive is corrupt or not a CSM backup")
	ErrLedgerBehind        = errors.New("the archive's admission ledger is behind this host's live ledger")
)

// Manifest is the JSON header at the top of every archive.
type Manifest struct {
	SchemaVersion  int               `json:"schema_version"`
	CSMVersion     string            `json:"csm_version"`
	SourceHostname string            `json:"source_hostname"`
	SourcePlatform map[string]string `json:"source_platform"`
	ExportTS       time.Time         `json:"export_ts"`
	Contents       []string          `json:"contents"`
	BboltBuckets   []string          `json:"bbolt_buckets,omitempty"`
	BboltSHA256    string            `json:"bbolt_sha256,omitempty"`
}

// ExportOptions configures Export.
type ExportOptions struct {
	StatePath    string                                   // /var/lib/csm/state, source for state JSON files
	RulesPath    string                                   // /opt/csm/rules, source for signature cache (empty -> skip)
	DstPath      string                                   // .csmbak file to create
	IncludeFile  func(string, os.FileInfo) bool           // optional selection of regular state and rule files for diagnostics
	CopyFirewall func(dir string, pin func() error) error // pins the ledger while choosing the firewall snapshot
	Manifest     Manifest                                 // caller fills CSMVersion/SourceHostname/SourcePlatform; rest filled here
}

// ExportResult summarises a successful export.
type ExportResult struct {
	Path          string
	Bytes         int64
	ArchiveSHA256 string
	BboltSHA256   string
}

// ImportOptions configures Import.
type ImportOptions struct {
	SrcPath               string
	StatePath             string
	RulesPath             string
	Only                  string // "all" | "baseline"
	ForcePlatformMismatch bool
	Force                 bool              // restore a ledger behind this host's live one
	CurrentPlatform       map[string]string // for the mismatch check
}

// ImportResult summarises a successful import.
type ImportResult struct {
	Manifest        Manifest
	BucketsRestored []string
	StateFiles      int
	RulesFiles      int
}

// Export writes a tar+zstd archive containing a bbolt snapshot, the
// state directory, and (optionally) the signature-rules directory. The
// daemon is the single source of truth for paths; the caller fills the
// manifest with hostname/version/platform.
func (db *DB) Export(opts ExportOptions) (*ExportResult, error) {
	if opts.DstPath == "" {
		return nil, errors.New("DstPath is empty")
	}
	if opts.StatePath == "" {
		return nil, errors.New("StatePath is empty")
	}

	man := opts.Manifest
	if man.SchemaVersion == 0 {
		man.SchemaVersion = ArchiveSchemaVersion
	}
	if man.ExportTS.IsZero() {
		man.ExportTS = time.Now().UTC()
	}
	man.Contents = []string{"bbolt", "state"}
	if opts.RulesPath != "" {
		man.Contents = append(man.Contents, "rules")
	}

	// Snapshot bbolt to a temp file in the same directory so we can hash it
	// and stream it into the tar without holding a long bolt transaction.
	snapDir := filepath.Dir(opts.DstPath)
	dstDirInfo, err := os.Stat(snapDir)
	if err != nil {
		return nil, fmt.Errorf("checking export destination: %w", err)
	}
	stateRoot, err := filepath.EvalSymlinks(opts.StatePath)
	if err != nil {
		return nil, fmt.Errorf("resolving export source: %w", err)
	}
	journal, err := ArchiveJournalSource(stateRoot, opts.DstPath)
	if err != nil {
		return nil, fmt.Errorf("checking the firewall journal: %w", err)
	}
	snap, err := os.CreateTemp(snapDir, "csm-export-bbolt-*.snap")
	if err != nil {
		return nil, fmt.Errorf("creating bbolt snapshot temp: %w", err)
	}
	snapPath := snap.Name()
	defer func() { _ = os.Remove(snapPath) }()

	// The diagnostic filter checks original inodes, never staging files.
	hasFirewall := opts.IncludeFile == nil || journal != nil && opts.IncludeFile(filepath.Join(stateRoot, FirewallJournalPath), journal)
	stage := snapPath + ".journal"
	fwDir := filepath.Join(stage, "firewall")
	if hasFirewall {
		if err = os.Mkdir(stage, 0o700); err != nil {
			_ = snap.Close()
			return nil, fmt.Errorf("copying the firewall state: %w", err)
		}
		defer func() { _ = os.RemoveAll(stage) }()
		if err = os.Mkdir(fwDir, 0o700); err != nil {
			_ = snap.Close()
			return nil, err
		}
	}
	if err = db.snapshotDatabases(snap, opts, stateRoot, fwDir, hasFirewall); err != nil {
		_ = snap.Close()
		return nil, err
	}
	if err = snap.Close(); err != nil {
		return nil, fmt.Errorf("closing bbolt snapshot: %w", err)
	}
	// Before the session pass, whose compaction then drops the freed pages.
	if err = DisarmLoginStandingSnapshot(snapPath); err != nil {
		return nil, err
	}
	if err = DisarmBrowserSessionsSnapshot(snapPath); err != nil {
		return nil, err
	}
	if err = DisarmFirewallRollbackSnapshot(snapPath); err != nil {
		return nil, err
	}
	// Describe the sanitized snapshot, not the live database: a full import
	// reports these buckets as restored.
	man.BboltBuckets, err = listSnapshotBuckets(snapPath)
	if err != nil {
		return nil, err
	}
	man.BboltSHA256, err = sha256File(snapPath)
	if err != nil {
		return nil, fmt.Errorf("hashing bbolt snapshot: %w", err)
	}

	if hasFirewall {
		if err = SettleArchiveFirewall(stage, snapPath); err != nil {
			return nil, err
		}
		if err = filterFirewallCopies(opts, stateRoot, fwDir); err != nil {
			return nil, err
		}
	}
	include := func(path string, info os.FileInfo) (bool, error) {
		if journal != nil && os.SameFile(info, journal) {
			return false, nil
		}
		// The daemon can create or replace the journal after the first
		// stat. Check aliases again with the archive input already open.
		if info.Name() == FirewallJournalName {
			current, statErr := ArchiveJournalSource(stateRoot, "")
			if statErr != nil {
				return false, fmt.Errorf("checking the firewall journal: %w", statErr)
			}
			if current != nil && os.SameFile(info, current) {
				return false, nil
			}
		}
		return opts.IncludeFile == nil || opts.IncludeFile(path, info), nil
	}

	// Build the archive on disk; hash it as we write. Close is called
	// explicitly below so any close error after fsync is surfaced --
	// silently dropping it would mean the operator gets "export
	// succeeded" for a file that may not be fully persisted.
	// O_NOFOLLOW: a local account that gets to create the destination name
	// first must not have the daemon write the archive through a symlink
	// into a file it can read.
	out, err := openArchiveOutput(opts.DstPath, 0600)
	if err != nil {
		return nil, fmt.Errorf("creating archive: %w", err)
	}
	// closed gates the deferred Close so the explicit Close below
	// can return its error without a double-close. success gates the
	// cleanup of the partial archive: any
	// error-return path between OpenFile and the final return removes
	// the half-written files so the operator does not mistake them
	// for a usable backup.
	closed := false
	success := false
	defer func() {
		if !closed {
			_ = out.Close()
		}
		if !success {
			_ = os.Remove(opts.DstPath)
		}
	}()

	archHash := sha256.New()
	mw := io.MultiWriter(out, archHash)
	zw, err := zstd.NewWriter(mw, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, fmt.Errorf("zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)

	// 1. manifest first so a streaming reader sees schema info before payload.
	manBytes, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	if err = writeTarFile(tw, manifestEntry, manBytes, man.ExportTS); err != nil {
		return nil, err
	}

	// 2. bbolt snapshot (already on disk).
	if err = streamFileToTar(tw, bboltSnapshotEntry, snapPath, man.ExportTS, nil); err != nil {
		return nil, err
	}

	// 3. state files (skip runtime-owned files captured separately or not at all).
	stateSkip := append([]string{"csm.db", FirewallJournalPath, stateLockFileName, "exports", clockResetPath}, TransientStatePaths...)
	if hasFirewall {
		// Also a file the copy lacks: a change during the walk belongs to
		// the next archive.
		for _, name := range FirewallFiles {
			stateSkip = append(stateSkip, "firewall/"+name)
		}
	}
	if err = walkDirIntoTar(tw, stateRoot, stateEntryPrefix, stateSkip, man.ExportTS, dstDirInfo, include); err != nil {
		return nil, err
	}
	if hasFirewall {
		for _, name := range FirewallFiles {
			err = streamFileToTar(tw, stateEntryPrefix+"firewall/"+name, filepath.Join(fwDir, name), man.ExportTS, nil)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
	}

	// 4. rules files (optional).
	if opts.RulesPath != "" {
		if err = walkDirIntoTar(tw, opts.RulesPath, rulesEntryPrefix, nil, man.ExportTS, dstDirInfo, include); err != nil {
			return nil, err
		}
	}

	if err = tw.Close(); err != nil {
		return nil, fmt.Errorf("closing tar: %w", err)
	}
	if err = zw.Close(); err != nil {
		return nil, fmt.Errorf("closing zstd: %w", err)
	}
	if err = out.Sync(); err != nil {
		return nil, fmt.Errorf("fsync archive: %w", err)
	}
	if err = out.Close(); err != nil {
		return nil, fmt.Errorf("closing archive: %w", err)
	}
	closed = true

	info, err := os.Stat(opts.DstPath)
	if err != nil {
		return nil, fmt.Errorf("stat archive: %w", err)
	}
	archiveSHA := hex.EncodeToString(archHash.Sum(nil))

	// Write companion .sha256 file alongside for operator verification.
	// O_NOFOLLOW for the same reason as the archive itself: the companion
	// can truncate whatever a planted symlink points at.
	companion := opts.DstPath + ".sha256"
	companionLine := fmt.Sprintf("%s  %s\n", archiveSHA, filepath.Base(opts.DstPath))
	if err = writeFileNoFollow(companion, []byte(companionLine), 0600); err != nil {
		return nil, fmt.Errorf("writing companion sha256: %w", err)
	}

	success = true
	return &ExportResult{
		Path:          opts.DstPath,
		Bytes:         info.Size(),
		ArchiveSHA256: archiveSHA,
		BboltSHA256:   man.BboltSHA256,
	}, nil
}

// Keep the ledger read transaction only until the two databases are copied.
// A retry releases its old read before starting another: a growing bbolt
// writer can need every reader to release the mapping.
func (db *DB) snapshotDatabases(snap *os.File, opts ExportOptions, stateRoot, out string, withFirewall bool) (err error) {
	var ledger *bolt.Tx
	defer func() {
		if ledger != nil {
			err = errors.Join(err, ledger.Rollback())
		}
	}()
	pin := func() error {
		if ledger != nil {
			if releaseErr := ledger.Rollback(); releaseErr != nil {
				return releaseErr
			}
		}
		var beginErr error
		ledger, beginErr = db.bolt.Begin(false)
		return beginErr
	}
	if withFirewall {
		if opts.CopyFirewall == nil {
			err = CopyFirewallFiles(stateRoot, out)
		} else {
			// A missing file is part of the snapshot. Startup can attach
			// the database immediately after the callback returns.
			err = opts.CopyFirewall(out, pin)
			if warnDamagedJournal(err) {
				err = nil
			}
		}
		if err != nil {
			return fmt.Errorf("copying the firewall state: %w", err)
		}
	}
	if ledger == nil {
		if err = pin(); err != nil {
			return err
		}
	}
	if _, err = ledger.WriteTo(snap); err != nil {
		return fmt.Errorf("bbolt snapshot: %w", err)
	}
	return nil
}

// SettleArchiveFirewall applies offline edits and a pending reset to the
// private snapshot. A legacy backup without a database stays in its format.
func SettleArchiveFirewall(stage, ledger string) error {
	if _, err := os.Stat(filepath.Join(stage, FirewallJournalPath)); os.IsNotExist(err) {
		if _, err = os.Stat(filepath.Join(stage, clockResetPath)); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	_, err := SettleStagedFirewall(stage, ledger)
	return err
}

func filterFirewallCopies(opts ExportOptions, stateRoot, out string) error {
	if opts.IncludeFile == nil {
		return nil
	}
	for _, name := range []string{firewallStateCopy, firewallLeaseCopy} {
		path := filepath.Join(stateRoot, "firewall", name)
		info, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if info == nil || !info.Mode().IsRegular() || !opts.IncludeFile(path, info) {
			if err = os.Remove(filepath.Join(out, name)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

// Import unpacks an archive into the target state and rules paths. Live
// daemons must be stopped first; callers enforce that before invoking, and
// hold the state lock throughout: the ledger comparison opens the target
// database read-only and nothing may write it meanwhile.
func Import(opts ImportOptions) (*ImportResult, error) {
	if opts.SrcPath == "" {
		return nil, errors.New("SrcPath is empty")
	}
	if opts.StatePath == "" {
		return nil, errors.New("StatePath is empty")
	}
	only := opts.Only
	if only == "" {
		only = "all"
	}
	switch only {
	case "all", "baseline":
	case "firewall":
		return nil, errors.New("the firewall state cannot be restored alone: it belongs to the admission ledger in the same archive; run a full import without --only")
	default:
		return nil, fmt.Errorf("invalid Only value %q (want all|baseline)", only)
	}
	if ReplaceListSaved(opts.StatePath) {
		if err := FinishReplaceList(opts.StatePath); err != nil {
			return nil, err
		}
	}
	if resolved, err := filepath.EvalSymlinks(opts.StatePath); err == nil {
		opts.StatePath = resolved
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	in, err := os.Open(opts.SrcPath)
	if err != nil {
		return nil, fmt.Errorf("opening archive: %w", err)
	}
	defer in.Close()

	zr, err := zstd.NewReader(in)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptArchive, err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)

	// Manifest must come first.
	hdr, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("%w: reading first entry: %v", ErrCorruptArchive, err)
	}
	if hdr.Name != manifestEntry {
		return nil, fmt.Errorf("%w: first entry is %q, want %q", ErrManifestMissing, hdr.Name, manifestEntry)
	}
	manBytes, err := io.ReadAll(tr)
	if err != nil {
		return nil, fmt.Errorf("%w: reading manifest: %v", ErrCorruptArchive, err)
	}
	var man Manifest
	if err = json.Unmarshal(manBytes, &man); err != nil {
		return nil, fmt.Errorf("%w: parsing manifest: %v", ErrCorruptArchive, err)
	}

	if man.SchemaVersion > ArchiveSchemaVersion {
		return nil, fmt.Errorf("%w: archive=%d binary=%d", ErrSchemaVersionTooNew, man.SchemaVersion, ArchiveSchemaVersion)
	}
	if !opts.ForcePlatformMismatch && !platformMatches(man.SourcePlatform, opts.CurrentPlatform) {
		return nil, fmt.Errorf("%w: archive=%v current=%v (use --force-platform-mismatch to override)", ErrPlatformMismatch, man.SourcePlatform, opts.CurrentPlatform)
	}

	// Stage every payload into a temp dir; commit only after a complete
	// successful read so a half-imported state is impossible.
	stage, err := os.MkdirTemp(filepath.Dir(opts.StatePath), "csm-import-stage-*")
	if err != nil {
		return nil, fmt.Errorf("creating staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	stagedBbolt := ""
	seen := make(map[string]bool)
	stateDir := filepath.Join(stage, "state")
	stagedState := []string{}
	stagedRules := []string{}

	for {
		nextHdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			return nil, fmt.Errorf("%w: reading entry: %v", ErrCorruptArchive, nextErr)
		}
		if nextHdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := filepath.Clean(nextHdr.Name)
		if slices.Contains(strings.Split(nextHdr.Name, "/"), "..") || filepath.IsAbs(clean) {
			return nil, fmt.Errorf("%w: unsafe entry name %q", ErrCorruptArchive, nextHdr.Name)
		}
		dst := filepath.Join(stage, clean)
		// Defence in depth against zip-slip: confirm the joined path still
		// resolves inside the staging dir even after symlinks / unusual
		// path elements in the archive header.
		rel, relErr := filepath.Rel(stage, dst)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("%w: unsafe entry name %q", ErrCorruptArchive, nextHdr.Name)
		}
		if IsStateDBLeftover(clean) || isTransientStateArchiveEntry(clean) {
			continue
		}
		// Only the snapshot may replace csm.db. Treating it as a state file
		// would let a baseline import replace the ledger without checking it.
		if clean == stateEntryPrefix+"csm.db" {
			return nil, fmt.Errorf("%w: database must be stored as %s", ErrCorruptArchive, bboltSnapshotEntry)
		}
		// The saved rows belong to the ledger, which a baseline leaves alone.
		if only == "baseline" && strings.HasPrefix(clean, stateEntryPrefix+"firewall/") {
			continue
		}
		if seen[clean] {
			return nil, fmt.Errorf("%w: duplicate entry %q", ErrCorruptArchive, clean)
		}
		seen[clean] = true
		if rel, ok := strings.CutPrefix(clean, stateEntryPrefix); ok && invalidStateTarget(rel) {
			return nil, fmt.Errorf("%w: invalid state file path %q", ErrCorruptArchive, clean)
		}
		if mkErr := os.MkdirAll(filepath.Dir(dst), 0700); mkErr != nil {
			return nil, fmt.Errorf("staging dir: %w", mkErr)
		}
		// #nosec G304 -- dst is filepath.Join(stage, clean) where stage is a freshly created MkdirTemp under StatePath's parent and clean has been validated three lines above (no ".." prefix, not absolute). Cannot escape the staging dir.
		f, openErr := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if openErr != nil {
			return nil, fmt.Errorf("staging file: %w", openErr)
		}
		// nextHdr.Size bound caps bytes copied so a hostile archive can't
		// drive the stage dir to fill the filesystem.
		if _, copyErr := io.CopyN(f, tr, nextHdr.Size); copyErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("staging copy %s: %w", clean, copyErr)
		}
		if closeErr := f.Close(); closeErr != nil {
			return nil, fmt.Errorf("closing staged file: %w", closeErr)
		}
		switch {
		case clean == bboltSnapshotEntry:
			stagedBbolt = dst
		case clean == firewallStateEntry || clean == journalEntry ||
			clean == stateEntryPrefix+"firewall/"+firewallLeaseCopy || clean == stateEntryPrefix+clockResetPath:
			// Settled with the rows below, and nothing without them.
		case strings.HasPrefix(clean, stateEntryPrefix):
			stagedState = append(stagedState, clean)
		case strings.HasPrefix(clean, rulesEntryPrefix):
			stagedRules = append(stagedRules, clean)
		}
	}

	// A tar end marker can arrive before the zstd checksum or a truncated
	// last block. Do not publish the import until both readers are done.
	if _, endErr := io.CopyN(io.Discard, zr, 1); endErr != io.EOF {
		return nil, fmt.Errorf("%w: invalid end of compressed archive", ErrCorruptArchive)
	}

	hasFirewall := false
	if only == "all" {
		if stagedBbolt == "" {
			return nil, fmt.Errorf("%w: %s import needs bbolt snapshot in archive", ErrCorruptArchive, only)
		}
		// Verify the staged bbolt snapshot against the hash the manifest recorded
		// at export time before anything is applied. zstd's frame CRC catches
		// transport corruption, but a snapshot that was altered before
		// compression would otherwise be promoted over csm.db unchecked. Empty
		// hash means a pre-hash archive; skip rather than reject.
		if man.BboltSHA256 != "" {
			gotHash, hashErr := sha256File(stagedBbolt)
			if hashErr != nil {
				return nil, fmt.Errorf("hashing staged bbolt snapshot: %w", hashErr)
			}
			if gotHash != man.BboltSHA256 {
				return nil, fmt.Errorf("%w: bbolt snapshot hash mismatch (archive manifest %s, staged %s)", ErrCorruptArchive, man.BboltSHA256, gotHash)
			}
		}
		if err = DisarmLoginStandingSnapshot(stagedBbolt); err != nil {
			return nil, err
		}
		if err = DisarmBrowserSessionsSnapshot(stagedBbolt); err != nil {
			return nil, err
		}
		if err = DisarmFirewallRollbackSnapshot(stagedBbolt); err != nil {
			return nil, err
		}
		if !opts.Force {
			if err = CheckLedgerRestore(stagedBbolt, filepath.Join(opts.StatePath, "csm.db")); err != nil {
				return nil, err
			}
		}
		if hasFirewall, err = PrepareFirewallRestore(stateDir, stagedBbolt, opts.StatePath); err != nil {
			return nil, err
		}
	}

	res := &ImportResult{Manifest: man}
	if only == "all" {
		// Older archives can list session buckets removed during sanitization.
		// Read the staged snapshot before applying any files to the destination.
		if res.BucketsRestored, err = listSnapshotBuckets(stagedBbolt); err != nil {
			return nil, err
		}
	}

	if err = os.MkdirAll(opts.StatePath, 0700); err != nil {
		return nil, fmt.Errorf("creating state path: %w", err)
	}
	opts.StatePath, err = filepath.Abs(opts.StatePath)
	if err != nil {
		return nil, err
	}
	opts.StatePath, err = filepath.EvalSymlinks(opts.StatePath)
	if err != nil {
		return nil, err
	}
	if only != "all" {
		stagedBbolt, stagedRules = "", nil
	}
	if err = replaceArchive(opts, stage, stagedBbolt, stagedState, stagedRules, hasFirewall, res); err != nil {
		return nil, err
	}
	return res, nil
}

// Publish all state files under the same plan. In particular a failed sync
// of the list must leave no new files beside the previous databases.
func replaceArchive(opts ImportOptions, stage, ledger string, state, rules []string, firewallToo bool, result *ImportResult) (err error) {
	var steps []ReplaceStep
	defer func() {
		if len(steps) == 0 || ReplaceListSaved(opts.StatePath) {
			return // a failed directory sync can still leave a published plan
		}
		for _, step := range steps {
			if step.From != "" {
				err = errors.Join(err, os.Remove(filepath.Join(filepath.Dir(step.To), step.From)))
			}
		}
	}()
	for _, rel := range state {
		installed, installErr := installArchiveFile(filepath.Join(stage, rel), opts.StatePath, strings.TrimPrefix(rel, stateEntryPrefix), opts.StatePath, &steps)
		if installErr != nil {
			return fmt.Errorf("restoring %s: %w", rel, installErr)
		}
		if installed {
			result.StateFiles++
		}
	}
	if ledger != "" {
		if err = prepareImportFile(ledger, opts.StatePath, "csm.db", &steps); err != nil {
			return err
		}
	}
	if firewallToo {
		for _, name := range FirewallFiles {
			rel := "firewall/" + name
			src := filepath.Join(stage, "state", rel)
			if _, statErr := os.Stat(src); os.IsNotExist(statErr) && name == firewallLeaseCopy {
				// Neither side has a saved clock. Do not leave an obsolete
				// stamped file for an older version to read.
				steps = append(steps, ReplaceStep{To: filepath.Join(opts.StatePath, rel)})
				continue
			} else if statErr != nil {
				return statErr
			}
			if err = prepareImportFile(src, opts.StatePath, rel, &steps); err != nil {
				return err
			}
			result.StateFiles++
		}
		// What is pending on this host was about the rows being replaced.
		for _, rel := range append([]string{clockResetPath}, firewallWindowPaths...) {
			steps = append(steps, ReplaceStep{To: filepath.Join(opts.StatePath, rel)})
		}
	}
	if opts.RulesPath != "" && len(rules) != 0 {
		root, resolveErr := importRulesRoot(opts.RulesPath, opts.StatePath)
		if resolveErr != nil {
			return resolveErr
		}
		for _, rel := range rules {
			installed, installErr := installArchiveFile(filepath.Join(stage, rel), root, strings.TrimPrefix(rel, rulesEntryPrefix), opts.StatePath, &steps)
			if installErr != nil {
				return fmt.Errorf("restoring %s: %w", rel, installErr)
			}
			if installed {
				result.RulesFiles++
			}
		}
	}
	if len(steps) == 0 {
		return nil
	}
	if err = SaveReplaceList(opts.StatePath, steps); err != nil {
		return err
	}
	steps = nil // the list now owns the files
	return FinishReplaceList(opts.StatePath)
}

// A file replacing the firewall directory or using a database, lock or
// recovery marker as a directory would prevent replay after the first rename.
func invalidStateTarget(rel string) bool {
	return rel == "firewall" || reservedStateParent(filepath.Dir(rel))
}

func reservedStateParent(rel string) bool {
	first, rest, _ := strings.Cut(rel, "/")
	if first != "firewall" {
		return protectedStateName(first)
	}
	name, _, _ := strings.Cut(rest, "/")
	return name == firewallStateCopy || protectedFirewallName(name)
}

// Resolve configured aliases before checking overlap. Only create a missing
// rules root after proving it cannot occupy a reserved state path.
func importRulesRoot(path, statePath string) (string, error) {
	root, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	var tail string
	for {
		existing, resolveErr := filepath.EvalSymlinks(root)
		if resolveErr == nil {
			root = filepath.Join(existing, tail)
			break
		}
		if !os.IsNotExist(resolveErr) || filepath.Dir(root) == root {
			return "", resolveErr
		}
		tail = filepath.Join(filepath.Base(root), tail)
		root = filepath.Dir(root)
	}
	if safepath.Within(root, statePath) {
		rel, relErr := filepath.Rel(statePath, root)
		if relErr != nil || reservedStateParent(rel) {
			return "", fmt.Errorf("rules directory %q overlaps reserved state", root)
		}
	}
	if err = os.MkdirAll(root, 0700); err != nil {
		return "", fmt.Errorf("creating rules path: %w", err)
	}
	return root, nil
}

func openImportParent(root, rel string) (*safepath.Dir, error) {
	d, err := safepath.OpenDir(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	return d.WalkPrivate(filepath.Dir(rel))
}

func prepareImportFile(src, root, rel string, steps *[]ReplaceStep) error {
	parent, err := openImportParent(root, rel)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	return stageBeside(src, filepath.Join(root, rel), parent, steps)
}

func stageBeside(src, dst string, parent *safepath.Dir, steps *[]ReplaceStep) error {
	if _, isDir, err := entryIn(parent, filepath.Base(dst)); err != nil {
		return err
	} else if isDir {
		return fmt.Errorf("restoring %s: it is a directory", dst)
	}
	from, err := safepath.OpenDir(filepath.Dir(src))
	if err != nil {
		return err
	}
	defer func() { _ = from.Close() }()
	name := ".csm-restore-new-" + rand.Text()
	if err := from.RenameTo(filepath.Base(src), parent, name); err != nil {
		return err
	}
	*steps = append(*steps, ReplaceStep{To: dst, From: name})
	return nil
}

func isTransientStateArchiveEntry(name string) bool {
	rel, ok := strings.CutPrefix(name, stateEntryPrefix)
	if !ok {
		return false
	}
	if rel == stateLockFileName || rel == "exports" || strings.HasPrefix(rel, "exports/") {
		return true
	}
	for _, transient := range TransientStatePaths {
		if rel == transient {
			return true
		}
	}
	return false
}

// platformMatches compares the archive's stored platform map against the
// current host. Empty maps match anything (used when a caller hasn't
// supplied detection results, e.g., in some test paths).
func platformMatches(a, b map[string]string) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	keys := []string{"os", "panel", "webserver"}
	for _, k := range keys {
		if a[k] != b[k] {
			return false
		}
	}
	return true
}

// listSnapshotBuckets returns the bucket names actually present in a
// snapshot file (not the static bucketNames slice; migrations may have
// removed some, and export sanitization removes others).
func listSnapshotBuckets(path string) ([]string, error) {
	if err := verifySnapshot(path); err != nil {
		return nil, err
	}
	snapshot, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("opening bbolt snapshot: %w", err)
	}
	out := []string{}
	err = snapshot.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
			out = append(out, string(name))
			return nil
		})
	})
	if closeErr := snapshot.Close(); err == nil && closeErr != nil {
		err = fmt.Errorf("closing bbolt snapshot: %w", closeErr)
	}
	if err != nil {
		return nil, fmt.Errorf("listing bbolt snapshot buckets: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

func writeTarFile(tw *tar.Writer, name string, data []byte, modTime time.Time) error {
	hdr := &tar.Header{
		Name:    name,
		Mode:    0600,
		Size:    int64(len(data)),
		ModTime: modTime,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("tar header %s: %w", name, err)
	}
	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("tar write %s: %w", name, err)
	}
	return nil
}

// streamFileToTar copies srcPath into the tar under name. There is a
// theoretical Stat-then-Copy race when the source file is replaced
// between f.Stat() and io.Copy() -- the tar writer would then see a
// mismatched byte count. In practice the only files this function
// reads on a live daemon are state JSON written via atomic-replace
// (so a mid-write read sees either the old or the new full content)
// and the bbolt snapshot (already a frozen copy on disk). The risk
// is bounded enough to live with for v1.
// sha256File returns the lowercase hex SHA-256 of a file, matching the
// encoding Export records in Manifest.BboltSHA256.
func sha256File(path string) (string, error) {
	// #nosec G304 -- path is the staged bbolt snapshot inside the import
	// staging dir (MkdirTemp under StatePath), not attacker-controlled.
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type archiveFilter func(string, os.FileInfo) (bool, error)

func streamFileToTar(tw *tar.Writer, name, srcPath string, modTime time.Time, include archiveFilter) error {
	// #nosec G304 -- srcPath is supplied by Export's caller (the daemon's control handler, sourced from cfg.StatePath / cfg.Signatures.RulesDir) or is the bbolt snapshot path created via os.CreateTemp earlier in Export. Both are root-controlled; csm runs as root via systemd. Not attacker-controlled.
	f, err := os.OpenFile(srcPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer f.Close()
	return streamOpenFileToTar(tw, name, srcPath, f, modTime, include)
}

func streamOpenFileToTar(tw *tar.Writer, name, srcPath string, f *os.File, modTime time.Time, include archiveFilter) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", srcPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("archive source %s is no longer a regular file", srcPath)
	}
	if include != nil {
		if keep, err := include(srcPath, info); err != nil || !keep {
			return err
		}
	}
	if name != bboltSnapshotEntry && SkipArchiveInput(f, info.Size(), name) {
		if name == journalEntry {
			return errors.New("cannot archive the firewall journal snapshot")
		}
		return nil
	}
	hdr := &tar.Header{
		Name:    name,
		Mode:    0600,
		Size:    info.Size(),
		ModTime: modTime,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("tar header %s: %w", name, err)
	}
	if _, err := io.Copy(tw, f); err != nil {
		return fmt.Errorf("tar copy %s: %w", name, err)
	}
	return nil
}

// walkDirIntoTar streams every regular file under srcDir into the tar
// under entryPrefix, skipping relative paths in the skip list. A skipped
// directory excludes its complete tree.
func walkDirIntoTar(tw *tar.Writer, srcDir, entryPrefix string, skip []string, modTime time.Time, dstDir os.FileInfo, include archiveFilter) error {
	skipSet := map[string]bool{}
	for _, s := range skip {
		skipSet[s] = true
	}
	// The configured root can be a directory alias. Descendant links and
	// special files are not restorable state.
	root, err := filepath.EvalSymlinks(srcDir)
	if errors.Is(err, os.ErrNotExist) && entryPrefix == rulesEntryPrefix {
		return nil
	}
	if err != nil {
		return err
	}
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if errors.Is(err, os.ErrNotExist) && path != root {
			return nil // the daemon goes on writing and removing files
		}
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if skipSet[rel] || IsStateDBLeftover(entryPrefix+rel) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		// A bind mount can expose the output under another source path.
		if info.IsDir() && os.SameFile(info, dstDir) {
			return fmt.Errorf("archive source contains the export destination at %s", path)
		}
		if path == root && !info.IsDir() {
			return fmt.Errorf("archive source %s is not a directory", srcDir)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		entry := entryPrefix + filepath.ToSlash(rel)
		if err = streamFileToTar(tw, entry, path, modTime, include); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	})
}

func protectedStateName(name string) bool {
	return name == "csm.db" || name == stateLockFileName || name == replaceListName
}

// The state copy, clock, journal and pending work change as a unit.
func protectedFirewallName(name string) bool {
	return name == FirewallJournalName || name == firewallLeaseCopy || name == filepath.Base(clockResetPath) ||
		slices.Contains(firewallWindowPaths, "firewall/"+name)
}

// A rule cache may point into the state directory. Only the canonical
// archive entries can supply the databases and their copies.
func installArchiveFile(src, root, rel, statePath string, steps *[]ReplaceStep) (bool, error) {
	dst := filepath.Join(root, rel)
	inState := safepath.Within(dst, statePath)
	if inState {
		relative, relErr := filepath.Rel(statePath, dst)
		if relErr != nil || invalidStateTarget(relative) {
			return false, fmt.Errorf("%w: invalid state destination %q", ErrCorruptArchive, dst)
		}
	}
	parent, err := openImportParent(root, rel)
	if err != nil {
		return false, err
	}
	defer func() { _ = parent.Close() }()
	name := filepath.Base(rel)
	if protectedStateName(name) {
		root, openErr := safepath.OpenDir(statePath)
		if openErr != nil {
			return false, openErr
		}
		defer func() { _ = root.Close() }()
		if same, checkErr := parent.SameFile(root); checkErr != nil || same {
			return false, checkErr
		}
	}
	if name == "state.json" || protectedFirewallName(name) {
		fw, openErr := openFirewallDir(statePath)
		if openErr != nil && !os.IsNotExist(openErr) {
			return false, openErr
		}
		if openErr == nil {
			defer func() { _ = fw.Close() }()
			if same, checkErr := parent.SameFile(fw); checkErr != nil || same {
				return false, checkErr
			}
		}
	}
	// Sibling directories such as the rules cache can be replayed under
	// the same state lock. Never expand recovery outside the state parent.
	if safepath.Within(dst, filepath.Dir(statePath)) {
		return true, stageBeside(src, dst, parent, steps)
	}
	from, err := safepath.OpenDir(filepath.Dir(src))
	if err != nil {
		return false, err
	}
	defer func() { _ = from.Close() }()
	if err := from.ReplaceTo(filepath.Base(src), parent, name); err != nil {
		return false, err
	}
	return true, parent.Sync()
}
