package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/state"
)

// sensitiveWatchset is the part of watchedFiles the live and the polling
// watcher read. Glob entries expand at runtime; non-glob entries appear once.
var sensitiveWatchset = watchedPatterns(func(w watchedFile) bool { return w.watch })

// Older releases use this marker for the content-only poller.
const sensitiveFileBaselineKey = "_sensitive_file_hash:__baseline_complete"

// sensitiveFileScheduleKeyPrefix keys each cron.d fingerprint bound to its
// content hash in the periodic check.
const sensitiveFileScheduleKeyPrefix = "_sensitive_file_schedule:"

// ExpandWatchset returns the absolute paths in the watchset, with globs
// expanded against the given filesystem root. Non-existent paths drop
// silently; the next refresh picks them up once they are created. root
// is "/" in production and a t.TempDir in tests.
func ExpandWatchset(root string) []string {
	paths, _ := expandWatchset(root, false)
	return paths
}

// SensitiveInventory reports whether a refresh may retire missing paths.
func SensitiveInventory() ([]string, bool) { return expandWatchset("/", false) }

func expandWatchset(root string, baseline bool) ([]string, bool) {
	complete := true
	var out []string
	for _, pat := range sensitiveWatchset {
		full := filepath.Join(root, pat)
		if strings.ContainsAny(pat, "*?[") {
			matches, ok := inventoryGlob(baseline, full)
			complete = complete && ok
			// A directory runs nothing by itself, and a link to one can
			// bring in files, which the set holds as well.
			out = append(out, slices.DeleteFunc(matches, func(path string) bool {
				info, err := osFS.Lstat(path)
				return err == nil && info.IsDir()
			})...)
			continue
		}
		out = append(out, full)
	}
	return out, complete
}

// classifySensitive returns the kind of a watchset path so findings can vary
// their severity and message.
func classifySensitive(path string) string {
	if row := watchedRow(path); row != nil {
		return row.kind
	}
	return ""
}

// watchedRow returns the row that puts path in the watchset, or nil. It
// compares trailing names, because ExpandWatchset can expand the set below
// another root.
func watchedRow(path string) *watchedFile {
	// The longest matching suffix wins. In particular a unit subdirectory
	// named cron.d does not turn its contents into scheduled jobs.
	var row *watchedFile
	best := 0
	for i := range watchedFiles {
		w := &watchedFiles[i]
		if !w.watch {
			continue
		}
		dir, entries, glob := strings.Cut(w.path, "/*")
		parent := path
		if glob {
			for range 1 + strings.Count(entries, "/*") {
				parent = filepath.Dir(parent)
			}
		}
		score := 0
		if strings.HasSuffix(parent, dir) {
			score = len(dir)
		} else if w.since < 2 && filepath.Base(parent) == filepath.Base(dir) {
			// Older callers also supply paths relative to a relocated parent.
			score = 1
			if glob {
				score = 2
			}
		}
		if score > best {
			best, row = score, w
		}
	}
	return row
}

// EvaluateSensitiveFileWrite returns a populated alert.Finding and true when
// the BPF live backend observed a write to a watchset path. It reads current
// content for content-bound self-write suppression.
// Returns false for paths classifySensitive does not recognise -- the BPF
// program already filters via its dev+inode map, but this guards against
// stale map entries pointing at unrelated files.
func EvaluateSensitiveFileWrite(path string, uid, pid uint32, comm string) (alert.Finding, bool) {
	content, err := readSensitiveContent(path)
	return EvaluateSensitiveFileWriteSnapshot(path, uid, pid, comm, content, err == nil)
}

// EvaluateSensitiveFileWriteSnapshot evaluates a live write against bytes
// captured with the file state that will be recorded for refresh deduplication.
// Keeping those two observations together prevents a concurrent rename from
// making the finding describe or suppress different content.
func EvaluateSensitiveFileWriteSnapshot(path string, uid, pid uint32, comm string, content []byte, contentKnown bool) (alert.Finding, bool) {
	write, emit := EvaluateSensitiveFileRewrite(SensitiveWrite{}, path, uid, pid, comm, content, contentKnown)
	return write.Finding, emit
}

// SensitiveWrite keeps the writer's proven ancestry separate from temporary
// reasons for a lower severity, such as a recent package transaction.
type SensitiveWrite struct {
	alert.Finding
	// Held marks a finding that was evaluated but not sent.
	Held           bool
	pid            uint32
	comm, ancestry string
}

// EvaluateSensitiveFileRewrite scores each snapshot independently. After a
// writer exits only its ancestry can be reused, and only for known content.
func EvaluateSensitiveFileRewrite(prior SensitiveWrite, path string, uid, pid uint32, comm string, content []byte, contentKnown bool) (SensitiveWrite, bool) {
	kind := classifySensitive(path)
	if kind == "" {
		return SensitiveWrite{}, false
	}
	// A root persistence file can be restored to CSM's own bytes before
	// the hook is evaluated. Only a snapshot comparison may ignore that
	// content. Keep self-write suppression for managed user crontabs.
	if !IsRootPersistence(path) && (contentKnown && isExpectedSelfWrite(path, content) || suppressedAsManagedWPCron(path, content)) {
		return SensitiveWrite{}, false
	}
	sev := alert.High
	if uid != 0 || holdsKnownLoader(path, content) {
		sev = alert.Critical
	}
	now := time.Now()
	f := alert.Finding{
		Severity:  sev,
		Check:     "sensitive_file_modified",
		Message:   fmt.Sprintf("Write to sensitive system file: %s (uid=%d)", path, uid),
		Details:   fmt.Sprintf("Class: %s, PID: %d, Comm: %s, User: %s", kind, pid, comm, LookupUser(uid)),
		FilePath:  path,
		Timestamp: now,
	}
	w := SensitiveWrite{pid: pid, comm: comm}
	if contentKnown && prior.FilePath == path && prior.pid == pid && prior.comm == comm && prior.Severity == alert.Warning {
		w.ancestry = prior.ancestry
	}
	w.Finding = w.rescore(f, kind, content, false, now)
	w.DedupKey = sensitiveWriteIdentity(path, kind, uid, w.Severity, content, contentKnown)
	return w, true
}

// sensitiveWriteIdentity names a write finding. PID and comm differ on every
// write; the file, its writer and the severity do not. Severity stays in the
// identity so a write demoted by provenance cannot hide a later undemoted
// one. The refresh diff skips content already reported live, so known content
// is part of it too: a second change to the same file is a new alert.
func sensitiveWriteIdentity(path, kind string, uid uint32, severity alert.Severity, content []byte, contentKnown bool) string {
	key := fmt.Sprintf("path=%q class=%s uid=%d severity=%s", path, kind, uid, severity)
	if contentKnown {
		key += fmt.Sprintf(" content=%x", sha256.Sum256(content))
	}
	return key
}

// SensitiveWriter is the process that renamed a file over a watched one.
// Ancestry names the trusted component behind it, or is empty.
type SensitiveWriter struct {
	UID, PID       uint32
	Comm, Ancestry string
}

// Outranks reports whether w is less trusted than other.
func (w SensitiveWriter) Outranks(other SensitiveWriter) bool {
	rank := func(w SensitiveWriter) int {
		switch {
		case w.UID != 0:
			return 2
		case w.Ancestry == "":
			return 1
		default:
			return 0
		}
	}
	return rank(w) > rank(other)
}

// Attribute adds the writer to a finding of the refresh diff and scores it by
// the rules for a live write. Content that is not known proves nothing about
// what a trusted writer left there.
func (w SensitiveWriter) Attribute(f alert.Finding, content []byte, contentKnown bool) alert.Finding {
	kind := classifySensitive(f.FilePath)
	if f.Severity == alert.Warning && (!contentKnown || w.UID != 0) {
		// The refresh lowered its own snapshot. Its reason cannot
		// explain an unread version or a non-root writer.
		f.Severity = alert.High
		f.Details = "Class: " + kind
	}
	f.Details = fmt.Sprintf("%s, PID: %d, Comm: %s, User: %s", f.Details, w.PID, w.Comm, LookupUser(w.UID))
	switch {
	case w.UID != 0:
		f.Severity = alert.Critical
	case f.Severity == alert.High && w.Ancestry != "" && contentKnown && !sensitiveContentVetoes(kind, content):
		f.Severity = alert.Warning
		f.Details = fmt.Sprintf("%s [demoted: %s]", f.Details, w.Ancestry)
	}
	f.DedupKey = sensitiveWriteIdentity(f.FilePath, kind, w.UID, f.Severity, content, contentKnown)
	return f
}

// EvaluateSensitiveFileAppearance returns a finding when a path no previous
// watchset refresh had seen shows up -- a genuinely new cron drop-in, sudoers
// fragment, or user crontab.
func EvaluateSensitiveFileAppearance(path string) (alert.Finding, bool) {
	content, err := readSensitiveContent(path)
	return evaluateSensitiveWatchsetChange(path, "New sensitive system file appeared", content, err == nil, false)
}

// EvaluateSensitiveFileReplaced returns a finding for a version of path that is
// no longer there. content is nil when nobody could read that version.
func EvaluateSensitiveFileReplaced(path string, gone bool, content []byte, scheduleOnly bool) (alert.Finding, bool) {
	summary := "Sensitive system file was replaced"
	if gone {
		summary = "Sensitive system file was replaced and removed"
	}
	// This version was checked for self-writes at capture. A later
	// restore can have the same bytes and a different file identity.
	return scoreSensitiveWatchsetChange(path, summary, content, scheduleOnly)
}

// SensitiveContentManaged reports content that CSM itself puts at path.
func SensitiveContentManaged(path string, content []byte, contentKnown bool) bool {
	return contentKnown && isExpectedSelfWrite(path, content) || suppressedAsManagedWPCron(path, content) || isOwnSeccompDropIn(path, content)
}

// SensitiveContentRank orders versions of path by what their content does to
// the severity: nothing, keep it from being lowered, or raise it.
func SensitiveContentRank(path string, content []byte) int {
	switch {
	case holdsKnownLoader(path, content):
		return 2
	case sensitiveContentVetoes(classifySensitive(path), content):
		return 1
	default:
		return 0
	}
}

// SensitiveContentCounts includes account files that the watcher itself
// checks for loaders. A scheduled check judges the other account files.
func SensitiveContentCounts(path string) bool {
	row := watchedRow(path)
	return row == nil || row.kind != "auth" || row.runner == ""
}

// ReplacementScore compares versions before the refresh can apply
// time-dependent evidence. The content rank breaks severity ties.
func (w SensitiveWriter) ReplacementScore(path string, content []byte, known, scheduleOnly bool) (alert.Severity, int) {
	rank := SensitiveContentRank(path, content)
	if w.UID != 0 || rank == 2 {
		return alert.Critical, rank
	}
	if known && (w.Ancestry != "" || scheduleOnly) && rank == 0 {
		return alert.Warning, rank
	}
	return alert.High, rank
}

// evaluateSensitiveWatchsetChange builds the finding both refresh-diff outcomes
// share. Callers pass the bytes that produced the compared digest so a later
// rewrite cannot change self-write suppression or cron-content scoring.
// scheduleOnly reports that those bytes differ from the previous snapshot
// only in the time of day of cron.d daily jobs.
func evaluateSensitiveWatchsetChange(path, summary string, content []byte, contentKnown, scheduleOnly bool) (alert.Finding, bool) {
	if SensitiveContentManaged(path, content, contentKnown) {
		return alert.Finding{}, false
	}
	return scoreSensitiveWatchsetChange(path, summary, content, scheduleOnly)
}

func scoreSensitiveWatchsetChange(path, summary string, content []byte, scheduleOnly bool) (alert.Finding, bool) {
	kind := classifySensitive(path)
	if kind == "" {
		return alert.Finding{}, false
	}
	now := time.Now()
	f := alert.Finding{
		Severity:  sensitiveContentSeverity(path, content),
		Check:     "sensitive_file_modified",
		Message:   fmt.Sprintf("%s: %s", summary, path),
		Details:   fmt.Sprintf("Class: %s", kind),
		FilePath:  path,
		Timestamp: now,
	}
	var scoreContent []byte
	if kind == "cron" {
		scoreContent = content
	}
	return rescoreSensitive(f, kind, scoreContent, 0, scheduleOnly, now), true
}

// SensitiveFileState is the stable identity of one watchset path. Regular-file
// inode churn is deliberately excluded, while security metadata and symlink
// targets remain visible. CronSchedule is the schedule fingerprint of a cron.d
// file, taken from the same bytes as ContentDigest, and empty for every other
// path.
type SensitiveFileState struct {
	ContentDigest    string
	PathIdentity     string
	CronSchedule     string
	OversizedVersion string
	WatchedTarget    string
	LinkIdentity     string
}

// NextSensitiveDigests builds the state snapshot for a refresh cycle and
// returns the exact readable regular-file content behind each digest. A path
// whose content cannot be read keeps its previous digest so a transient read
// error does not surface as a content change. Non-regular objects retain type
// identity without being read. Paths absent from paths drop out. prev is only
// read and is never mutated.
func NextSensitiveDigests(prev map[string]SensitiveFileState, paths []string) (map[string]SensitiveFileState, map[string][]byte) {
	return NextSensitiveDigestsWithVersions(prev, paths, nil)
}

// NextSensitiveDigestsWithVersions also records the file identities used for
// content and size checks. A stat at delivery could describe a later replacement.
func NextSensitiveDigestsWithVersions(prev map[string]SensitiveFileState, paths []string, versions map[string]string) (map[string]SensitiveFileState, map[string][]byte) {
	return readSensitiveDigests(prev, paths, versions, RootWatchLinks(paths))
}

// SensitiveEventDigests compares a batch between inventories. A watched
// unit still owns its content when only its enabling link has an event.
func SensitiveEventDigests(prev map[string]SensitiveFileState, paths []string) (map[string]SensitiveFileState, map[string][]byte) {
	return readSensitiveDigests(prev, paths, nil, rootWatchLinks(paths, prev))
}

// RecheckSensitiveDigests rereads only the files with events and aliases
// of the same vendor unit. Resolving links needs the full inventory, but
// reading unrelated files could pick up a change ahead of its event.
func RecheckSensitiveDigests(prev map[string]SensitiveFileState, paths []string, changed map[string]struct{}, versions map[string]string) (map[string]SensitiveFileState, map[string][]byte) {
	var links map[string]RootWatchLink
	targets := make(map[string]bool)
	for path := range changed {
		if !IsRootPersistence(path) {
			continue
		}
		if links == nil {
			links = RootWatchLinks(paths)
		}
		if target := links[path].resolved; target != "" {
			targets[target] = true
		}
	}
	again := make([]string, 0, len(changed))
	for _, path := range paths {
		if _, ok := changed[path]; ok || targets[links[path].resolved] {
			again = append(again, path)
			delete(versions, path)
		}
	}
	return readSensitiveDigests(prev, again, versions, links)
}

func readSensitiveDigests(prev map[string]SensitiveFileState, paths []string, versions map[string]string, links map[string]RootWatchLink) (map[string]SensitiveFileState, map[string][]byte) {
	next := make(map[string]SensitiveFileState, len(paths))
	contents := make(map[string][]byte, len(paths))
	for _, path := range paths {
		if link, ok := links[path]; ok && link.Watched != "" {
			next[path] = SensitiveFileState{PathIdentity: link.Identity, WatchedTarget: link.Watched}
			continue
		}
		root := IsRootPersistence(path)
		state := prev[path]
		identity, regularContent, identityKnown, info := sensitivePathInfo(path)
		if identityKnown {
			if root {
				link := links[path]
				state.WatchedTarget = link.peer
				state.LinkIdentity = link.Identity
				identity = rootPathIdentity(identity, info, link)
			}
			state.PathIdentity = identity
		}
		if !regularContent {
			if root && identityKnown {
				state.ContentDigest = ""
				state.OversizedVersion = ""
			}
			next[path] = state
			continue
		}
		var data []byte
		var err error
		if root && info.Size() > accountFileMaxBytes {
			err = errAccountFileTooLarge
		} else {
			data, err = readSensitiveRegularFile(path)
		}
		switch {
		case errors.Is(err, errAccountFileTooLarge):
			// A size refusal is evidence even on a same-mode replacement.
			// Keep the last digest for comparison when reads resume.
			state.OversizedVersion = integrity.FileChangeKey(info)
			if versions != nil {
				versions[path] = state.OversizedVersion
			}
			if root {
				// The version already identifies both size transitions. A live
				// write has no prior digest to carry into its matching snapshot.
				state.ContentDigest = ""
			}
		case err == nil:
			if versions != nil {
				versions[path] = integrity.FileChangeKey(info)
			}
			state.OversizedVersion = ""
			sum := sha256.Sum256(data)
			state.ContentDigest = hex.EncodeToString(sum[:])
			if !root {
				state.CronSchedule = cronScheduleFingerprint(path, data)
			}
			contents[path] = data
		case root && state.ContentDigest == "" && state.OversizedVersion == "":
			// A forced baseline has no visible prior digest. Do not overwrite
			// the live reference with a metadata-only snapshot of a regular file.
			state = prev[path]
		}
		next[path] = state
	}
	return next, contents
}

type sensitiveRegularFileReader interface {
	ReadRegularFile(string) ([]byte, error)
}

// Production uses a nonblocking, fd-verified read. The fallback keeps custom
// test providers source-compatible after the preceding type check.
func readSensitiveRegularFile(path string) ([]byte, error) {
	if IsRootPersistence(path) {
		return readSensitiveContent(path)
	}
	if reader, ok := osFS.(sensitiveRegularFileReader); ok {
		return reader.ReadRegularFile(path)
	}
	return osFS.ReadFile(path)
}

func readSensitiveContent(path string) ([]byte, error) {
	if !IsRootPersistence(path) {
		return osFS.ReadFile(path)
	}
	data, large, err := readLinkedFileHead(path, accountFileMaxBytes)
	if large {
		return nil, errAccountFileTooLarge
	}
	return data, err
}

func sensitivePathIdentity(path string) (identity string, regularContent, ok bool) {
	identity, regularContent, ok, _ = sensitivePathInfo(path)
	return
}

func sensitivePathInfo(path string) (string, bool, bool, os.FileInfo) {
	info, err := osFS.Lstat(path)
	if err != nil {
		return "", false, false, nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := osFS.Readlink(path)
		if err != nil {
			return "", false, false, nil
		}
		targetInfo, err := osFS.Stat(path)
		if err != nil {
			return "symlink\x00" + target + "\x00unresolved", false, true, nil
		}
		resolvedIdentity, regular := sensitiveResolvedIdentity(targetInfo)
		return "symlink\x00" + target + "\x00" + resolvedIdentity, regular, true, targetInfo
	}
	identity, regular := sensitiveResolvedIdentity(info)
	return identity, regular, true, info
}

func sensitiveResolvedIdentity(info os.FileInfo) (string, bool) {
	modeType := info.Mode() & os.ModeType
	identity := fmt.Sprintf("type\x00%x\x00perm\x00%o", modeType, info.Mode().Perm())
	if uid, gid, ok := sensitiveFileOwnership(info); ok {
		identity += fmt.Sprintf("\x00owner\x00%d\x00%d", uid, gid)
	}
	if modeType == 0 {
		return identity, true
	}
	if fileIdentity, ok := selfWriteIdentityFromFileInfo(info); ok {
		identity += fmt.Sprintf("\x00%d\x00%d", fileIdentity.Device, fileIdentity.Inode)
	}
	return identity, false
}

// DiffSensitiveWatchset compares two refresh snapshots of the watchset and
// returns the findings the newer one warrants. Both maps are keyed by
// absolute path. contents holds the bytes used for cur's content digests.
//
// Identity is the path, never the inode. Keying on dev+inode reported every
// atomic rewrite (write temp, rename over) as a brand-new file, which is how
// /etc/passwd came to "appear" 16 times in a month on a live host. A path the
// previous snapshot knew about can only have changed, not appeared.
//
// Paths that vanished produce nothing: the caller unwatches the inode, and a
// deletion is not evidence of the tampering this watchset exists to catch.
//
// liveReported holds the exact states whose live-hook findings were delivered
// since the last refresh. A matching state is adopted without a duplicate.
// For the original rows, a hook reporting a write still leaves the
// appearance of the path for the refresh to report.
func DiffSensitiveWatchset(prev, cur map[string]SensitiveFileState, contents map[string][]byte, liveReported map[string]SensitiveFileState) []alert.Finding {
	paths := make([]string, 0, len(cur))
	for path := range cur {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	var findings []alert.Finding
	for _, path := range paths {
		curState := cur[path]
		prevState, known := prev[path]
		content, contentKnown := contents[path]
		if live, ok := liveReported[path]; ok && IsRootPersistence(path) && live.PathIdentity != "" {
			// A return to the last refresh's bytes is a change if a live
			// write in between delivered a different version.
			prevState, known = live, true
		}
		// Two aliases for one vendor unit observe the same edit. A
		// change of the alias itself still needs its own finding.
		if peer, ok := cur[curState.WatchedTarget]; ok && known && curState.LinkIdentity != "" &&
			prevState.LinkIdentity == curState.LinkIdentity && curState.ContentDigest == peer.ContentDigest && curState.OversizedVersion == peer.OversizedVersion {
			continue
		}
		if target := curState.WatchedTarget; !known && target != "" {
			// Installing and enabling a new unit is a single change,
			// even when its size prevents a content comparison.
			_, installed := cur[target]
			_, existed := prev[target]
			if installed && !existed {
				continue
			}
		}
		switch {
		case curState.OversizedVersion != "" && curState.OversizedVersion != prevState.OversizedVersion:
			f, _ := OversizedFileFinding("sensitive_file_modified", path, errAccountFileTooLarge)
			f.Timestamp = time.Now()
			findings = append(findings, f)
		case !known:
			if f, emit := evaluateSensitiveWatchsetChange(path, "New sensitive system file appeared", content, contentKnown, false); emit {
				findings = append(findings, f)
			}
		case !sensitiveFileStateChanged(prevState, curState):
			// Unknown evidence and equivalent regular-file rewrites do not
			// establish a change.
		case sensitiveLiveReportMatches(liveReported[path], curState):
			// The live hook already delivered a finding for this exact state.
		default:
			summary := "Content changed on sensitive system file"
			if prevState.PathIdentity != "" && curState.PathIdentity != "" && prevState.PathIdentity != curState.PathIdentity {
				summary = "Path identity changed on sensitive system file"
			}
			// A metadata change is its own evidence; only a pure content
			// change can be shown to have moved daily jobs and nothing else.
			scheduleOnly := contentKnown && curState.ScheduleOnlySince(prevState)
			if f, emit := evaluateSensitiveWatchsetChange(path, summary, content, contentKnown, scheduleOnly); emit {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// ScheduleOnlySince reports whether the two snapshots prove that only
// the time of day changed. It also applies to intermediate replacements.
func (cur SensitiveFileState) ScheduleOnlySince(prev SensitiveFileState) bool {
	return prev.OversizedVersion == "" && cur.OversizedVersion == "" && prev.PathIdentity == cur.PathIdentity &&
		cronScheduleUnchanged(prev.CronSchedule, cur.CronSchedule)
}

func sensitiveFileStateChanged(prev, cur SensitiveFileState) bool {
	contentChanged := prev.ContentDigest != "" && cur.ContentDigest != "" && prev.ContentDigest != cur.ContentDigest
	pathChanged := prev.PathIdentity != "" && cur.PathIdentity != "" && prev.PathIdentity != cur.PathIdentity
	return contentChanged || pathChanged || prev.OversizedVersion != cur.OversizedVersion
}

func sensitiveLiveReportMatches(reported, cur SensitiveFileState) bool {
	return reported.ContentDigest != "" && reported.PathIdentity != "" && reported == cur
}

// CheckSensitiveFiles is the periodic safety-net that runs when the BPF
// live monitor is unavailable or disabled. Root persistence rows share
// their full snapshots with the live backend. The original rows keep
// their content-only references.
//
// It returns every change of a watched file. PollSensitiveFiles is what the
// daemon delivers from.
func CheckSensitiveFiles(_ context.Context, _ *config.Config, store *state.Store) []alert.Finding {
	var findings []alert.Finding
	pollSensitiveFiles(store, func(f alert.Finding, _ string) bool {
		findings = append(findings, f)
		return true
	})
	return findings
}

// PollSensitiveFiles runs CheckSensitiveFiles and delivers each change that no
// scheduled check has reported.
func PollSensitiveFiles(cfg *config.Config, store *state.Store, deliver func(alert.Finding) bool) {
	pollSensitiveFiles(store, func(f alert.Finding, digest string) bool {
		return ReportWatchedChange(cfg, store, f, digest, deliver)
	})
}

// pollSensitiveFiles hands emit each finding with the digest of the content it
// describes, which is empty for a file that was too large to read.
func pollSensitiveFiles(store *state.Store, emit func(f alert.Finding, digest string) bool) {
	if store == nil {
		return
	}
	RecordPreloadEntries(store)
	started := time.Now()
	var quiet []string
	_, baselineComplete := store.GetRaw(sensitiveFileBaselineKey)
	paths, complete := expandWatchset("/", store.Baselining())
	pollRootPersistence(store, paths, complete, emit)
	for _, path := range paths {
		if IsRootPersistence(path) {
			continue
		}
		key := "_sensitive_file_hash:" + path
		scheduleKey := sensitiveFileScheduleKeyPrefix + path
		data, err := osFS.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				store.KeepReference(key)
				store.KeepReference(scheduleKey)
			}
			if f, oversized := OversizedFileFinding("sensitive_file_modified", path, err); oversized {
				f.Timestamp = time.Now()
				emit(f, "")
			}
			continue
		}
		sum := sha256.Sum256(data)
		hashHex := hex.EncodeToString(sum[:])

		prev, ok := store.GetRaw(key)
		schedule := cronScheduleSnapshotFingerprint(path, data)
		prevSchedule, _ := store.GetRaw(scheduleKey)
		// Commit both references only after delivery. A rejected change
		// must still compare against the same content and schedule on retry.
		accept := func() {
			store.SetRaw(key, hashHex)
			if schedule != "" {
				store.SetRaw(scheduleKey, hashHex+":"+schedule)
			} else {
				store.DeleteRaw(scheduleKey)
			}
		}
		if !ok {
			if baselineComplete {
				f, report := evaluateSensitiveWatchsetChange(path, "New sensitive system file appeared", data, true, false)
				if report && !emit(f, hashHex) {
					continue
				}
			}
			quiet = append(quiet, path)
			accept()
			continue
		}
		if prev == hashHex || isExpectedSelfWrite(path, data) || suppressedAsManagedWPCron(path, data) {
			quiet = append(quiet, path)
			accept()
			continue
		}
		kind := classifySensitive(path)
		var contentForScore []byte
		if kind == "cron" {
			contentForScore = data
		}
		hashChange := alert.Finding{
			Severity:  sensitiveContentSeverity(path, data),
			Check:     "sensitive_file_modified",
			Message:   fmt.Sprintf("Periodic check: content hash changed for %s", path),
			Details:   fmt.Sprintf("Previous: %s, Current: %s", prev, hashHex),
			FilePath:  path,
			Timestamp: time.Now(),
		}
		scheduleOnly := cronScheduleBaselineUnchanged(prev, prevSchedule, schedule)
		if emit(rescoreSensitive(hashChange, kind, contentForScore, 0, scheduleOnly, time.Now()), hashHex) {
			accept()
		}
	}
	ForgetFileReports(store, started, quiet...)
	if complete && !baselineComplete {
		store.SetRaw(sensitiveFileBaselineKey, "1")
	}
}
