package store

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

// writeFileNoFollow is os.WriteFile that refuses to write through a
// symlink standing at path.
//
// #nosec G304 G703 -- path is the export destination the operator named.
func writeFileNoFollow(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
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
	"firewall/rollback.sh",
}

// Backup and export snapshots are created beside the output selected by the
// operator. That directory can itself be part of a later archive.
var (
	exportScratchName = regexp.MustCompile(`^(csm-export-bbolt-[0-9]+\.snap(\.journal)?|\.csm-journal-[A-Z2-7]{26,}|\.session-free-[0-9]+)$`)
	// atomicio's name for a file until it is complete.
	unfinishedName = regexp.MustCompile(`^\..+\.[0-9]+\.tmp$`)
	dbScratchName  = regexp.MustCompile(`^(\.csm-backup-db-[0-9]+\.snap|\.csm-backup-[0-9]+\.tmp\.journal|\.csm-restore-(old|new)-[0-9]+)$`)
)

// IsExportScratch identifies temporary snapshots the scheduler can remove
// while holding the exclusive lock on its destination.
func IsExportScratch(name string) bool { return exportScratchName.MatchString(name) }

// IsStateDBLeftover identifies a CSM database preview or temporary copy,
// including files beneath a directory moved aside by restore.
func IsStateDBLeftover(rel string) bool {
	for part := range strings.SplitSeq(rel, "/") {
		if part == "csm.db.compact.tmp" || part == firewallCompactName || IsExportScratch(part) ||
			dbScratchName.MatchString(part) || unfinishedName.MatchString(part) {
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
	StatePath    string                         // /var/lib/csm/state, source for state JSON files
	RulesPath    string                         // /opt/csm/rules, source for signature cache (empty -> skip)
	DstPath      string                         // .csmbak file to create
	IncludeFile  func(string, os.FileInfo) bool // optional selection of regular state and rule files for diagnostics
	CopyFirewall func(dir string) error         // writes FirewallFiles to dir from the open database, nil for a stopped daemon
	Manifest     Manifest                       // caller fills CSMVersion/SourceHostname/SourcePlatform; rest filled here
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

	err = db.bolt.View(func(tx *bolt.Tx) error {
		_, werr := tx.WriteTo(snap)
		return werr
	})
	if err != nil {
		_ = snap.Close()
		return nil, fmt.Errorf("bbolt snapshot: %w", err)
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

	fwDir := snapPath + ".journal"
	hasFirewall := false
	// A diagnostic filter must see the original path and inode, not the
	// unrelated name and inode of the sanitized copy.
	if opts.IncludeFile == nil || journal != nil && opts.IncludeFile(filepath.Join(stateRoot, FirewallJournalPath), journal) {
		if err = os.Mkdir(fwDir, 0o700); err != nil {
			return nil, fmt.Errorf("copying the firewall state: %w", err)
		}
		defer func() { _ = os.RemoveAll(fwDir) }()
		if err = copyArchiveFirewall(opts, stateRoot, fwDir); err != nil {
			return nil, fmt.Errorf("copying the firewall state: %w", err)
		}
		hasFirewall = true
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
	out, err := os.OpenFile(opts.DstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("creating archive: %w", err)
	}
	// closed gates the deferred Close so the explicit Close below
	// can return its error without a double-close. success gates the
	// cleanup of the partial archive + companion file: any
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
			_ = os.Remove(opts.DstPath + ".sha256")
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
	stateSkip := append([]string{"csm.db", FirewallJournalPath, stateLockFileName, "exports"}, TransientStatePaths...)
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

// copyArchiveFirewall writes the firewall files of one moment to out. Without
// a usable database the copies in the state directory still hold every row.
func copyArchiveFirewall(opts ExportOptions, stateRoot, out string) error {
	if opts.CopyFirewall == nil {
		if err := CopyFirewallFiles(stateRoot, out); err != nil {
			return err
		}
	} else {
		if err := opts.CopyFirewall(out); err != nil && !warnDamagedJournal(err) {
			return err
		}
		dir, err := openFirewallDir(stateRoot)
		if err == nil {
			err = errors.Join(copyFirewallCopies(dir, out, false), dir.Close())
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if opts.IncludeFile == nil {
		return nil
	}
	for _, name := range []string{firewallStateCopy, firewallLeaseCopy} {
		path := filepath.Join(stateRoot, "firewall", name)
		if info, err := os.Lstat(path); err == nil && !opts.IncludeFile(path, info) {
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
	var firewallState, journal bool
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
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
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
		if clean == firewallStateEntry && firewallState || clean == journalEntry && journal {
			return nil, fmt.Errorf("%w: duplicate entry %q", ErrCorruptArchive, clean)
		}
		if strings.HasPrefix(clean, journalEntry+"/") || strings.HasPrefix(clean, firewallStateEntry+"/") {
			return nil, fmt.Errorf("%w: invalid firewall file path %q", ErrCorruptArchive, clean)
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
		case clean == firewallStateEntry:
			firewallState = true
		case clean == journalEntry:
			journal = true
		case clean == stateEntryPrefix+"firewall/"+firewallLeaseCopy || clean == stateEntryPrefix+clockResetPath:
			// Settled with the rows below, and nothing without them.
		case strings.HasPrefix(clean, stateEntryPrefix):
			stagedState = append(stagedState, clean)
		case strings.HasPrefix(clean, rulesEntryPrefix):
			stagedRules = append(stagedRules, clean)
		}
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
		if firewallState || journal {
			if hasFirewall, err = SettleStagedFirewall(stateDir, stagedBbolt); err != nil {
				return nil, err
			}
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
	if err = checkRestoreTargets(opts.StatePath, hasFirewall); err != nil {
		return nil, err
	}
	for _, rel := range stagedState {
		installed, installErr := installArchiveFile(filepath.Join(stage, rel), filepath.Join(opts.StatePath, strings.TrimPrefix(rel, stateEntryPrefix)), opts.StatePath)
		if installErr != nil {
			return nil, fmt.Errorf("restoring %s: %w", rel, installErr)
		}
		if installed {
			res.StateFiles++
		}
	}
	if only != "all" {
		return res, nil
	}
	if opts.RulesPath != "" {
		if err = os.MkdirAll(opts.RulesPath, 0700); err != nil {
			return nil, fmt.Errorf("creating rules path: %w", err)
		}
		for _, rel := range stagedRules {
			installed, installErr := installArchiveFile(filepath.Join(stage, rel), filepath.Join(opts.RulesPath, strings.TrimPrefix(rel, rulesEntryPrefix)), opts.StatePath)
			if installErr != nil {
				return nil, fmt.Errorf("restoring %s: %w", rel, installErr)
			}
			if installed {
				res.RulesFiles++
			}
		}
	}
	replaced, err := replaceDatabases(stagedBbolt, stateDir, opts.StatePath, hasFirewall)
	if err != nil {
		return nil, err
	}
	res.StateFiles += replaced
	return res, nil
}

// checkRestoreTargets refuses what the list of renames could not replace,
// before anything is.
func checkRestoreTargets(statePath string, firewallToo bool) error {
	targets := []string{"csm.db"}
	if firewallToo {
		if err := os.MkdirAll(filepath.Join(statePath, "firewall"), 0o700); err != nil {
			return err
		}
		dir, err := openFirewallDir(statePath) // refuses a link
		if err != nil {
			return fmt.Errorf("restoring firewall state: %w", err)
		}
		if err = dir.Close(); err != nil {
			return err
		}
		for _, name := range FirewallFiles {
			targets = append(targets, "firewall/"+name)
		}
	}
	for _, name := range targets {
		info, err := os.Lstat(filepath.Join(statePath, name))
		if err == nil && info.IsDir() {
			return fmt.Errorf("restoring %s: it is a directory", name)
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// replaceDatabases puts the ledger and the firewall files of one archive in
// place together, and reports the number of firewall files.
func replaceDatabases(ledger, stagedState, statePath string, firewallToo bool) (files int, err error) {
	root, err := filepath.Abs(statePath)
	if err != nil {
		return 0, err
	}
	var steps []ReplaceStep
	saved := false
	defer func() {
		if saved {
			return // the list needs them, now or at the next start
		}
		for _, step := range steps {
			if step.From != "" {
				err = errors.Join(err, os.Remove(filepath.Join(filepath.Dir(step.To), step.From)))
			}
		}
	}()
	add := func(src, dst string) error {
		name, placeErr := placeBeside(src, dst)
		if placeErr != nil {
			return fmt.Errorf("restoring %s: %w", filepath.Base(dst), placeErr)
		}
		steps = append(steps, ReplaceStep{To: dst, From: name})
		return nil
	}
	if err = add(ledger, filepath.Join(root, "csm.db")); err != nil {
		return 0, err
	}
	if firewallToo {
		for _, name := range FirewallFiles {
			src := filepath.Join(stagedState, "firewall", name)
			if _, statErr := os.Stat(src); os.IsNotExist(statErr) {
				continue // no saved clock
			}
			if err = add(src, filepath.Join(root, "firewall", name)); err != nil {
				return 0, err
			}
			files++
		}
		// What is pending on this host was about the rows being replaced.
		for _, rel := range append([]string{clockResetPath}, firewallWindowPaths...) {
			steps = append(steps, ReplaceStep{To: filepath.Join(root, rel)})
		}
	}
	if err = SaveReplaceList(statePath, steps); err != nil {
		return 0, err
	}
	saved = true
	return files, FinishReplaceList(statePath)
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
		if skipSet[rel] || IsStateDBLeftover(rel) {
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

// Only replaceDatabases may supply the state and journal. Another
// entry can reach the same directory through an overlapping rules root
// or a link. Check the directory that will receive the rename.
func installArchiveFile(src, dst, statePath string) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return false, err
	}
	parent, err := safepath.OpenDir(filepath.Dir(dst))
	if err != nil {
		return false, err
	}
	defer func() { _ = parent.Close() }()
	name := filepath.Base(dst)
	if name == FirewallJournalName || name == "state.json" {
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
