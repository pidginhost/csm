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
	firewallStatePath  = "firewall/state.json"
	firewallStateEntry = stateEntryPrefix + firewallStatePath
	journalEntry       = stateEntryPrefix + FirewallJournalPath
)

var transientStatePaths = []string{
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
	dbScratchName     = regexp.MustCompile(`^(\.csm-backup-db-[0-9]+\.snap|\.csm-backup-[0-9]+\.tmp\.journal|\.csm-restore-(old|new)-[0-9]+)$`)
)

// IsExportScratch identifies temporary snapshots the scheduler can remove
// while holding the exclusive lock on its destination.
func IsExportScratch(name string) bool { return exportScratchName.MatchString(name) }

// IsStateDBLeftover identifies a CSM database preview or temporary copy,
// including files beneath a directory moved aside by restore.
func IsStateDBLeftover(rel string) bool {
	for part := range strings.SplitSeq(rel, "/") {
		if part == "csm.db.compact.tmp" || IsExportScratch(part) || dbScratchName.MatchString(part) {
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
	StatePath   string                                                 // /var/lib/csm/state, source for state JSON files
	RulesPath   string                                                 // /opt/csm/rules, source for signature cache (empty -> skip)
	DstPath     string                                                 // .csmbak file to create
	IncludeFile func(string, os.FileInfo) bool                         // optional selection of regular state and rule files for diagnostics
	CopyJournal func(path string, pinState func() error) (bool, error) // live journal copy, nil for a stopped daemon
	Manifest    Manifest                                               // caller fills CSMVersion/SourceHostname/SourcePlatform; rest filled here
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
	Only                  string // "all" | "baseline" | "firewall"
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

	journalPath := snapPath + ".journal"
	journalSource := filepath.Join(stateRoot, FirewallJournalPath)
	var hasJournal bool
	var rows *os.File
	defer func() {
		if rows != nil {
			_ = rows.Close()
		}
	}()
	liveSnapshot := false
	// A diagnostic filter must see the original path and inode, not the
	// unrelated name and inode of the sanitized copy.
	if opts.IncludeFile == nil || journal != nil && opts.IncludeFile(journalSource, journal) {
		if opts.CopyJournal != nil {
			hasJournal, err = opts.CopyJournal(journalPath, func() error {
				if rows != nil {
					_ = rows.Close()
				}
				var openErr error
				rows, openErr = openFirewallRows(stateRoot)
				liveSnapshot = openErr == nil
				return openErr
			})
		} else {
			hasJournal, err = CopyFirewallJournal(stateRoot, journalPath)
		}
		if (hasJournal || err != nil) && !errors.Is(err, os.ErrExist) {
			defer func() { _ = os.Remove(journalPath) }()
		}
		if warnDamagedJournal(err) {
			hasJournal = false
		} else if err != nil {
			return nil, fmt.Errorf("copying the firewall journal: %w", err)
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
	stateSkip := append([]string{"csm.db", FirewallJournalPath, stateLockFileName, "exports"}, transientStatePaths...)
	if liveSnapshot {
		// Absence at the time of the snapshot matters too. A first
		// change during the walk belongs to the next archive.
		stateSkip = append(stateSkip, firewallStatePath)
		if rows != nil {
			path := filepath.Join(stateRoot, firewallStatePath)
			if err = streamOpenFileToTar(tw, firewallStateEntry, path, rows, man.ExportTS, include); err != nil {
				return nil, err
			}
		}
	}
	if err = walkDirIntoTar(tw, stateRoot, stateEntryPrefix, stateSkip, man.ExportTS, dstDirInfo, include); err != nil {
		return nil, err
	}

	if hasJournal {
		if err = streamFileToTar(tw, journalEntry, journalPath, man.ExportTS, nil); err != nil {
			return nil, err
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
	case "all", "baseline", "firewall":
	default:
		return nil, fmt.Errorf("invalid Only value %q (want all|baseline|firewall)", only)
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
		// Firewall-only imports merge database buckets and ignore these files.
		if only == "firewall" && strings.HasPrefix(clean, stateEntryPrefix+"firewall/") {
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
		if clean == firewallStateEntry || clean == journalEntry {
			if syncErr := f.Sync(); syncErr != nil {
				_ = f.Close()
				return nil, fmt.Errorf("syncing staged %s: %w", clean, syncErr)
			}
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
		case strings.HasPrefix(clean, stateEntryPrefix):
			stagedState = append(stagedState, clean)
		case strings.HasPrefix(clean, rulesEntryPrefix):
			stagedRules = append(stagedRules, clean)
		}
	}

	if (only == "all" || only == "firewall") && stagedBbolt == "" {
		return nil, fmt.Errorf("%w: %s import needs bbolt snapshot in archive", ErrCorruptArchive, only)
	}

	baselineFirewall := only == "baseline" && firewallState
	// Verify the staged bbolt snapshot against the hash the manifest recorded
	// at export time before any bbolt-consuming import applies payloads.
	// zstd's frame CRC catches transport corruption, but a snapshot that was
	// altered before compression would otherwise be promoted over csm.db
	// unchecked. Baselines carrying firewall state also use this snapshot
	// for the ledger guard. Empty hash means a pre-hash archive; skip rather
	// than reject.
	if (only == "all" || only == "firewall" || baselineFirewall) && stagedBbolt != "" && man.BboltSHA256 != "" {
		gotHash, hashErr := sha256File(stagedBbolt)
		if hashErr != nil {
			return nil, fmt.Errorf("hashing staged bbolt snapshot: %w", hashErr)
		}
		if gotHash != man.BboltSHA256 {
			return nil, fmt.Errorf("%w: bbolt snapshot hash mismatch (archive manifest %s, staged %s)", ErrCorruptArchive, man.BboltSHA256, gotHash)
		}
	}
	if (only == "all" || only == "firewall") && stagedBbolt != "" {
		if err := DisarmLoginStandingSnapshot(stagedBbolt); err != nil {
			return nil, err
		}
		if err := DisarmBrowserSessionsSnapshot(stagedBbolt); err != nil {
			return nil, err
		}
		if err := DisarmFirewallRollbackSnapshot(stagedBbolt); err != nil {
			return nil, err
		}
	}

	// The firewall part merges only fw:* buckets; the others replace the
	// ledger or put the firewall state saved beside it next to this one.
	if !opts.Force && (only == "all" || baselineFirewall) {
		if err := CheckLedgerRestore(stagedBbolt, filepath.Join(opts.StatePath, "csm.db")); err != nil {
			return nil, err
		}
	}

	res := &ImportResult{Manifest: man}
	if only == "all" {
		// Older archives can list session buckets removed during sanitization.
		// Read the staged snapshot before applying any files to the destination.
		restored, listErr := listSnapshotBuckets(stagedBbolt)
		if listErr != nil {
			return nil, listErr
		}
		res.BucketsRestored = restored
	}

	// Apply state files (always, unless caller filtered everything out).
	if only == "all" || only == "baseline" {
		if firewallState && journal {
			if err := DisarmFirewallJournalSnapshot(filepath.Join(stage, journalEntry)); err != nil {
				return nil, fmt.Errorf("disarming restored firewall journal: %w", err)
			}
		}
		if err := os.MkdirAll(opts.StatePath, 0700); err != nil {
			return nil, fmt.Errorf("creating state path: %w", err)
		}
		if firewallState {
			if err := restoreFirewallFiles(stage, opts.StatePath, journal); err != nil {
				return nil, fmt.Errorf("restoring firewall state: %w", err)
			}
			res.StateFiles++
			if journal {
				res.StateFiles++
			}
		}
		for _, rel := range stagedState {
			src := filepath.Join(stage, rel)
			dst := filepath.Join(opts.StatePath, strings.TrimPrefix(rel, stateEntryPrefix))
			installed, err := installArchiveFile(src, dst, opts.StatePath)
			if err != nil {
				return nil, fmt.Errorf("restoring %s: %w", rel, err)
			}
			if installed {
				res.StateFiles++
			}
		}
	}

	// Apply rules files (only=all only; baseline and firewall skip rules).
	if only == "all" && opts.RulesPath != "" {
		if err := os.MkdirAll(opts.RulesPath, 0700); err != nil {
			return nil, fmt.Errorf("creating rules path: %w", err)
		}
		for _, rel := range stagedRules {
			src := filepath.Join(stage, rel)
			dst := filepath.Join(opts.RulesPath, strings.TrimPrefix(rel, rulesEntryPrefix))
			installed, err := installArchiveFile(src, dst, opts.StatePath)
			if err != nil {
				return nil, fmt.Errorf("restoring %s: %w", rel, err)
			}
			if installed {
				res.RulesFiles++
			}
		}
	}

	// Apply bbolt:
	//   only=all      -> wholesale rename the snapshot over csm.db
	//   only=firewall -> open snapshot read-only and copy fw:* buckets
	//                    into the target bbolt
	//   only=baseline -> skip bbolt entirely
	switch only {
	case "all":
		target := filepath.Join(opts.StatePath, "csm.db")
		if _, err := installArchiveFile(stagedBbolt, target, opts.StatePath); err != nil {
			return nil, fmt.Errorf("restoring csm.db: %w", err)
		}
	case "firewall":
		restored, err := mergeFirewallBucketsFromSnapshot(stagedBbolt, opts.StatePath)
		if err != nil {
			return nil, fmt.Errorf("merging firewall buckets: %w", err)
		}
		res.BucketsRestored = restored
	case "baseline":
		// no bbolt work
	}

	return res, nil
}

// The journal belongs to the rows in state.json. Pin their shared parent
// so neither a replacement nor a deletion can follow a link out of state.
func restoreFirewallFiles(stage, statePath string, journal bool) error {
	src, err := safepath.OpenDir(filepath.Join(stage, stateEntryPrefix, "firewall"))
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	if err = os.MkdirAll(filepath.Join(statePath, "firewall"), 0o700); err != nil {
		return err
	}
	dst, err := openFirewallDir(statePath)
	if err != nil {
		return err
	}
	defer func() { _ = dst.Close() }()

	// Retire the old journal first. A crash between renames can then
	// leave rows without history, never history for different rows.
	// A regular placeholder also prevents moving a directory into stage.
	old, err := src.CreateTemp()
	if err != nil {
		return err
	}
	if err = old.Close(); err != nil {
		return err
	}
	err = dst.ReplaceTo(FirewallJournalName, src, old.Name())
	hadJournal := err == nil
	if !hadJournal && !os.IsNotExist(err) {
		return err
	}
	restoreJournal := func(cause error) error {
		if !hadJournal {
			return cause
		}
		return errors.Join(cause, src.ReplaceTo(old.Name(), dst, FirewallJournalName), dst.Sync())
	}
	if hadJournal {
		if err = dst.Sync(); err != nil {
			return restoreJournal(err)
		}
	}

	// Exchange keeps the previous state available for rollback without
	// ever removing the authoritative name from the live directory.
	const rows = "state.json"
	info, err := dst.Stat(rows)
	hadRows := !os.IsNotExist(err)
	switch {
	case !hadRows:
		err = src.RenameTo(rows, dst, rows)
	case err != nil && !errors.Is(err, syscall.ELOOP):
		return restoreJournal(err)
	case info != nil && info.IsDir():
		return restoreJournal(fmt.Errorf("%s is a directory", rows))
	default:
		err = src.ExchangeTo(rows, dst, rows)
	}
	if err != nil {
		return restoreJournal(err)
	}
	if err = dst.Sync(); err == nil {
		if !journal {
			return nil
		}
		if err = src.RenameTo(FirewallJournalName, dst, FirewallJournalName); err == nil {
			return dst.Sync()
		}
	}
	var rollback error
	if hadRows {
		rollback = src.ReplaceTo(rows, dst, rows)
	} else {
		rollback = dst.Remove(rows)
	}
	if rollback = errors.Join(rollback, dst.Sync()); rollback != nil {
		// Do not put old history beside rows we could not put back.
		return errors.Join(err, fmt.Errorf("restoring previous firewall state: %w", rollback))
	}
	return restoreJournal(err)
}

func isTransientStateArchiveEntry(name string) bool {
	rel, ok := strings.CutPrefix(name, stateEntryPrefix)
	if !ok {
		return false
	}
	if rel == stateLockFileName || rel == "exports" || strings.HasPrefix(rel, "exports/") {
		return true
	}
	for _, transient := range transientStatePaths {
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

// Pin the inode, not just its name. Like the state walk, omit links and
// missing files. The engine writes a new inode on every state change.
func openFirewallRows(root string) (*os.File, error) {
	dir, err := openFirewallDir(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	f, err := dir.OpenFile("state.json", os.O_RDONLY, 0)
	if os.IsNotExist(err) || errors.Is(err, syscall.ELOOP) {
		return nil, nil
	}
	return f, err
}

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
		return streamFileToTar(tw, entry, path, modTime, include)
	})
}

// Only restoreFirewallFiles may supply the state and journal. Another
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

func isFirewallBucket(name string) bool {
	return strings.HasPrefix(name, "fw:")
}
