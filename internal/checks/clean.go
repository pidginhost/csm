package checks

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/safepath"
)

// CleanResult describes the outcome of a cleaning attempt.
type CleanResult struct {
	Path       string
	Cleaned    bool
	BackupPath string
	Removals   []string // descriptions of what was removed
	Error      string
	// Refused marks a safety refusal without changing the customer file.
	// It consumes attempt capacity but does not indicate a broken action.
	Refused bool
	// WholeFile marks a refusal because cleaning would leave nothing of a file
	// that sends no page output: it is quarantined whole instead.
	WholeFile        bool
	wholeFileInfo    os.FileInfo
	wholeFileContent []byte
	warning          string
	// outside: somebody else's change stopped the replacement.
	outside bool
	// suppressed leaves the file and the automatic response budget untouched.
	suppressed bool
}

var (
	// Leading class is [\s\x00\x0b] rather than \s: an injection can pad
	// the line start with NUL or vertical-tab bytes that Go's \s does not
	// cover. Detection still flags the file (analyzePHPContent is not
	// anchored); widening the class here lets the surgical cleaner strip
	// the injection instead of falling back to whole-file quarantine.
	cleanRegexpMaliciousInclude = regexp.MustCompile(
		`(?i)^[\s\x00\x0b]*@include\s*\(\s*(?:` +
			`['"](?:/tmp/|/dev/shm/|/var/tmp/)` +
			`|base64_decode\s*\(` +
			`|str_rot13\s*\(` +
			`|gzinflate\s*\(` +
			`)`)
	cleanRegexpVarInclude = regexp.MustCompile(`(?i)^[\s\x00\x0b]*@include\s*\(\s*\$[a-zA-Z_]+\s*\)`)
	cleanRegexpCloseOpen  = regexp.MustCompile(`(?i)\?>\s*<\?php`)
	cleanRegexpInlineEval = regexp.MustCompile(
		`(?i)^[\s\x00\x0b]*(?:@?)eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(`)
	cleanRegexpMultiB64   = regexp.MustCompile(`(?i)(?:base64_decode\s*\(\s*){2,}`)
	cleanRegexpChainedB64 = regexp.MustCompile(`(?i)\$\w+\s*=\s*base64_decode\s*\(\s*base64_decode`)
	cleanRegexpChrChain   = regexp.MustCompile(`(?i)\bchr\s*\(\s*\d+\s*\)(?:\s*\.?\s*\bchr\s*\(\s*\d+\s*\)){4,}`)
	// WordPress reads these headers from comments, so the block that holds one
	// is site code whatever else it runs.
	cleanRegexpWPHeader = regexp.MustCompile(`(?im)^(?:[ \t]*<\?php)?[ \t/*#@]*(?:Plugin|Template|Theme) Name:`)
	// Enough calls to spell a word, however each one is written.
	cleanRegexpManyChrCalls = regexp.MustCompile(`(?is)(?:\bchr\b.*?){5}`)
	// Statements that only give a variable a short literal or constant.
	cleanRegexpPlainData = regexp.MustCompile(`^(?:[\s;]|` + phpVariableName + `\s*=\s*(?:'[^'\\]{0,99}'|"[^"\\$]{0,99}"|[\w.+-]{1,99})\s*;)*$`)
	cleanRegexpPackHex   = regexp.MustCompile(`(?i)pack\s*\(\s*["']H\*["']\s*,`)
	cleanRegexpHexVar    = regexp.MustCompile(`(?:"\x5c\x78[0-9a-fA-F]{2}){3,}|(?:\\x[0-9a-fA-F]{2}){3,}`)
)

// cleanMaxFileSize bounds how large a file surgical cleaning will read
// into memory. The detector that routes a file here (analyzePHPContent)
// only inspects bounded head and tail windows, so an attacker can match a
// signature inside those windows and pad the rest to many gigabytes. Reading
// that whole file with io.ReadAll plus the strings.Split and regex passes
// below would OOM the root daemon. Above this ceiling we refuse; the caller
// decides whether whole-file quarantine is safe for that remediation path.
// Legitimate plugin/theme PHP files are far smaller than this. Var, not
// const, so tests can lower it. 8 MiB.
var cleanMaxFileSize int64 = 8 << 20

// CleanInfectedFile attempts to surgically remove malicious code from a PHP file
// while preserving the legitimate content. Always creates a backup first.
//
// Cleaning strategies (tried in order):
// 1. Prepend injection - remove malicious code blocks at start of file (entropy-validated)
// 2. @include injection - remove @include lines pointing to /tmp, eval, base64, or via variables
// 3. Append injection - remove malicious code after closing ?> or end of PSR-12 file
// 4. Inline eval injection - remove eval(base64_decode(...)) single-line injections
func CleanInfectedFile(path string) CleanResult {
	if absolute, err := filepath.Abs(path); err == nil && fileResponseReadOnly(absolute) {
		newCleanAction(path).finish(fileReadOnly.Error)
		return CleanResult{Path: path, Refused: true, Error: fileReadOnly.Error}
	}
	return cleanInfectedFileIdentified(path, nil, nil)
}

// site goes into the backup's record, so a restore can check it. It grants
// nothing here.
func cleanInfectedFileIdentified(path string, expected os.FileInfo, site *alert.SiteBinding) CleanResult {
	return cleanInfectedFileAt(path, expected, site, nil, "", nil)
}

func cleanInfectedFileAt(path string, expected os.FileInfo, site *alert.SiteBinding, pin *sitePin, identity string, auto *config.Config) (result CleanResult) {
	result = CleanResult{Path: path}
	audit := newCleanAction(path)
	defer func() {
		if !result.suppressed {
			audit.finish(result.Error)
		}
	}()

	var target *cleanTarget
	var err error
	if pin != nil {
		target, err = pin.open(path, expected)
	} else {
		target, err = openCleanTarget(path)
	}
	if err != nil {
		result.Refused = errors.Is(fileResponseSourceError(err), errFileResponseRefused)
		result.Error = fmt.Sprintf("cannot read file: %v", err)
		return result
	}
	defer target.Close()
	if expected != nil && (!sameFileIdentity(expected, target.Info) || identity == "" && !sameContentShape(expected, target.Info)) {
		result.Refused = true
		result.Error = "file changed before automatic cleaning"
		return result
	}
	audit.rec.Result = actionlog.Failed
	data, err := target.readForClean()
	if err != nil {
		result.Refused = errors.Is(err, errFileResponseRefused)
		if result.Refused {
			audit.rec.Result = actionlog.Refused
		}
		result.Error = err.Error()
		return result
	}

	if identity != "" && contentIdentity(target.Info, hashBytes(data)) != identity {
		audit.rec.Result = actionlog.Refused
		result.Refused = true
		result.Error = changedSinceScan
		return result
	}
	target.original = data
	audit.capture(target, data)
	// The package check can outlast a reload. Decide before even the
	// backup, including when the next step would be a whole-file move.
	content, removals, refusal := cleanedContent(path, data)
	if auto != nil && ResponseDryRun(auto) {
		result.suppressed = true
		return result
	}
	// Create backup before any modification
	backupDir := filepath.Join(quarantineDir, "pre_clean")
	backupPath := newQuarantinePath(backupDir, path)

	// Metadata sidecar derived from the same fd we read, so a directory
	// race after open cannot change the metadata we record.
	meta := quarantineMetadata(path, target.Info, "Pre-clean backup (surgical cleaning)")
	meta.Site = site
	if err := storeQuarantineBackup(backupPath, data, meta, 0600); err != nil {
		result.Error = fmt.Sprintf("cannot create durable backup: %v", err)
		return result
	}
	result.BackupPath = backupPath

	if refusal != nil {
		audit.rec.Result = actionlog.Refused
		result.Refused = true
		result.Error = refusal.Error()
		if removesWholeFile(refusal) {
			result.WholeFile = true
			result.wholeFileInfo = target.Info
			result.wholeFileContent = data
		}
		return result
	}

	audit.rec.Reason = strings.Join(removals, "; ")
	if err := audit.replace(target, []byte(content), backupPath); err != nil {
		result.Refused = pin == nil && errors.Is(err, errFileResponseRefused)
		result.outside = causedOutside(err)
		result.Error = fmt.Sprintf("cannot write cleaned file: %v", err)
		if pin != nil {
			result.Error += "; backup retained at " + backupPath
		}
		return result
	}

	result.Cleaned = true
	result.Removals = removals
	if pin != nil {
		// After exchange and removal this descriptor still names the original.
		if info, err := target.File.Stat(); err != nil {
			result.warning = "\nWarning: could not count remaining hard links"
		} else if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 0 {
			result.warning = fmt.Sprintf("\nWarning: %d other hard link(s) still reach the original file", st.Nlink)
		}
	}
	// Keep the pre-rewrite change time, but only a successful cleanup proves
	// the file contained an injection.
	companionSweeps.add(path, target.Info, time.Now())
	return result
}

var errCleanLeavesNothing = errors.New("cleaning would leave nothing of the file - quarantine it whole instead")

func removesWholeFile(refusal error) bool {
	return errors.Is(refusal, errCleanLeavesNothing) || errors.Is(refusal, errHidesCreatedAdmin)
}

// cleanedContent is surgicalClean for the file at path. WordPress deactivates
// a plugin whose file is gone, so a backdoor plugin can go whole. A theme or
// a file of an official release stays with the cleaner.
func cleanedContent(path string, data []byte) (string, []string, error) {
	if installedPluginEntry(path) && hidesCreatedAdmin(string(data)) && !shippedByRelease(path) {
		return "", nil, errHidesCreatedAdmin
	}
	return surgicalClean(data)
}

// surgicalClean returns data with every known injection removed and a
// description of each removal, or why the result must not replace the file.
// errCleanLeavesNothing marks malware that is the whole file.
func surgicalClean(data []byte) (string, []string, error) {
	content := string(data)
	var removals []string
	unsafe := false
	apply := func(remove func(string) (string, []string)) {
		next, removed := remove(content)
		unsafe = unsafe || len(removed) > 0 && next == content
		content = next
		removals = append(removals, removed...)
	}

	// Judge the whole block before any individual line can remove the
	// evidence that made it suspect.
	apply(removePrependInjection)
	keptSuspect := suspectFirstBlock(content) != nil
	apply(removeIncludeInjections)
	// Remove append injections (handles files with and without closing ?>)
	apply(removeAppendInjection)
	// Strategy 4: Remove inline eval(base64_decode(...)) injections
	apply(removeInlineEvalInjections)
	// Strategy 5: Remove multi-layer base64 decode chains
	apply(removeMultiLayerBase64)
	// Strategy 6: Remove chr()/pack() constructed code
	apply(removeChrPackInjections)
	// Strategy 7: Remove hex-encoded variable injections
	apply(removeHexVarInjections)

	if unsafe {
		return "", nil, errors.New("removing the injection would change how PHP reads the rest of the file; manual review required")
	}
	// If nothing was removed, file couldn't be cleaned
	if len(removals) == 0 || len(content) == len(data) {
		return "", nil, errors.New("no known injection patterns found - manual review required")
	}
	if cleanLeavesNothing(content) {
		// Line and block removals can take site code with the injection; a
		// stub would lose it as well, so the file goes to quarantine whole,
		// where a restore can recover it. Page output stays for an operator.
		if !phpWithoutOutput(string(data)) {
			return "", nil, errors.New("cleaning would erase the file's page output; manual review required")
		}
		return "", nil, errCleanLeavesNothing
	}
	if err := cleanedContentJudged(content); err != nil {
		return "", nil, err
	}
	if keptCodeNeedsReview(content, keptSuspect) {
		return "", nil, errors.New("code kept as site code could hide malware; manual review required")
	}
	return content, removals, nil
}

// cleanedContentJudged refuses a result that may still hold malicious code.
func cleanedContentJudged(content string) error {
	// Some checks take quadratic time on hostile input, so do not raise this.
	if len(content) > phpContentReadSize+phpContentTailSize {
		return errors.New("file is too large to check after cleaning; manual review required")
	}
	for _, view := range phpShortTagViews(content) {
		indicators := PHPContentIndicators([]byte(view))
		if len(indicators) > 1 || len(indicators) == 1 && phpIndicatorExecutes(indicators[0]) {
			return errors.New("malicious code would remain after cleaning; manual review required")
		}
		if tailNeedsReview(view) {
			return errors.New("code that stays could hide malware; manual review required")
		}
	}
	return nil
}

// keptCodeNeedsReview reports whether a removal spared code that is still
// suspect. A chain of chr() calls hides what it spells. keptBlock says that the
// first PHP block looked like an injection and stays as possible site code. It
// may then hold nothing but plain data, and the code after it needs a check too.
func keptCodeNeedsReview(content string, keptBlock bool) bool {
	for _, view := range phpShortTagViews(content) {
		code := PHPExecutableCode(view)
		if cleanRegexpManyChrCalls.MatchString(code) {
			return true
		}
		if !keptBlock {
			continue
		}
		if codeNeedsReview(code) {
			return true
		}
		block := code
		for _, boundary := range cleanRegexpCloseOpen.FindAllStringIndex(view, -1) {
			// PHPExecutableCode writes ";" only for a tag that ends PHP code.
			if code[boundary[0]] == ';' {
				block = code[:boundary[0]]
				break
			}
		}
		if !cleanRegexpPlainData.MatchString(block) {
			return true
		}
	}
	return false
}

// PreviewCleanInfectedFile shows the change CleanInfectedFile would make to
// path as a unified diff. It writes no backup, file or action record.
func PreviewCleanInfectedFile(path string) (string, error) {
	path, data, err := readCleanTarget(path)
	if err != nil {
		return "", err
	}
	if previewTooLarge(data) {
		return "", errPreviewTooLarge
	}
	content, _, err := cleanedContent(path, data)
	if err != nil {
		return "", err
	}
	return renderChangeDiff(path, data, []byte(content))
}

func readCleanTarget(path string) (string, []byte, error) {
	target, err := openCleanTarget(path)
	if err != nil {
		return "", nil, fmt.Errorf("cannot read file: %w", err)
	}
	defer target.Close()
	data, err := target.readForClean()
	return target.Path, data, err
}

func (t *cleanTarget) readForClean() ([]byte, error) {
	size := t.Info.Size()
	if size <= cleanMaxFileSize {
		data, err := io.ReadAll(io.LimitReader(t.File, cleanMaxFileSize+1))
		if err != nil {
			return nil, fmt.Errorf("cannot read file: %w", err)
		}
		size = int64(len(data))
		if size <= cleanMaxFileSize {
			return data, nil
		}
	}
	return nil, refuseFileResponse(fmt.Errorf("file too large to clean (%d bytes > %d)", size, cleanMaxFileSize))
}

type cleanTarget struct {
	Path            string
	Dir             *safepath.Dir
	Name            string
	File            *os.File
	Info            os.FileInfo
	original        []byte
	UID             int
	GID             int
	replacementInfo os.FileInfo
	installed       bool
	// entryKept: a refused replacement left a file in its recovery directory.
	entryKept  bool
	OwnerKnown bool
	// The caller holds the parent and any site binding through the exchange.
	pin *sitePin
}

func (t *cleanTarget) Close() {
	if t.File != nil {
		_ = t.File.Close()
	}
	if t.Dir != nil {
		_ = t.Dir.Close()
	}
}

// openCleanTarget opens path without following a symlink in any component.
// The account owner controls every directory below its home, so a symlink
// planted anywhere on the path after the caller's checks must not steer the
// read or the replacement into another tree.
func openCleanTarget(path string) (*cleanTarget, error) {
	return openCleanTargetFlags(path, os.O_RDONLY)
}

func openCleanTargetFlags(path string, flags int) (*cleanTarget, error) {
	parent, name := filepath.Split(path)
	if name == "" || name == "." || name == ".." {
		return nil, fmt.Errorf("invalid target path %q", path)
	}
	parent, err := filepath.Abs(parent)
	if err != nil {
		return nil, fmt.Errorf("resolve parent directory: %w", err)
	}
	if err = refuseJailTarget(filepath.Join(parent, name)); err != nil {
		return nil, err
	}
	dir, err := safepath.OpenDirNoFollow(parent)
	if err != nil {
		return nil, fmt.Errorf("open parent directory: %w", fileResponseSourceError(err))
	}
	return openCleanTargetIn(dir, path, name, flags)
}

// openCleanTargetIn opens name in the pinned directory of path and takes
// over dir.
func openCleanTargetIn(dir *safepath.Dir, path, name string, flags int) (*cleanTarget, error) {
	closeDir := true
	defer func() {
		if closeDir {
			_ = dir.Close()
		}
	}()

	file, err := dir.OpenFile(name, flags, 0)
	if err != nil {
		return nil, err
	}
	closeFile := true
	defer func() {
		if closeFile {
			_ = file.Close()
		}
	}()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, refuseFileResponse(fmt.Errorf("refusing non-regular file (mode=%v)", info.Mode()))
	}

	target := &cleanTarget{
		Path: path,
		Dir:  dir,
		Name: name,
		File: file,
		Info: info,
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		target.UID = int(stat.Uid)
		target.GID = int(stat.Gid)
		target.OwnerKnown = true
	}

	closeDir = false
	closeFile = false
	return target, nil
}

var closeCleanTemp = (*os.File).Close

// cleanAfterTempCreated lets a test act as the account owner once the staged
// replacement exists in the directory the owner controls.
var cleanAfterTempCreated = func(string) {}
var syncCleanParent = (*safepath.Dir).Sync

// writeCleanedFileAtomic stages content under the pinned parent directory.
// Owner and mode are set on the staged descriptor, never by path.
func writeCleanedFileAtomic(target *cleanTarget, content []byte) error {
	// Keep both versions until the displaced file matches the backup.
	if target.pin != nil {
		if err := target.pin.inPlace(target.Path); err != nil {
			return fmt.Errorf("%w. Nothing was changed", err)
		}
		replacement := pinnedReplacement{target: target, root: filepath.Dir(target.Path), original: target.original, cleaned: content}
		return replacement.installIn(target.Dir)
	}
	tmp, tmpName, err := createCleanTempFile(target.Dir)
	if err != nil {
		return err
	}
	cleanAfterTempCreated(filepath.Join(filepath.Dir(target.Path), tmpName))
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = target.Dir.Remove(tmpName)
		}
		_ = tmp.Close()
	}()

	if _, err := tmp.Write(content); err != nil {
		return err
	}
	if target.OwnerKnown {
		if err := tmp.Chown(target.UID, target.GID); err != nil {
			return err
		}
	}
	if err := tmp.Chmod(cleanReplacementMode(target.Info.Mode())); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	replacementInfo, statErr := tmp.Stat()
	if statErr != nil {
		return statErr
	}
	if err := closeCleanTemp(tmp); err != nil {
		return err
	}

	if err := verifyCleanTargetUnchanged(target); err != nil {
		return err
	}
	// The owner can replace the staged name too. Install only the file
	// written above, so a refusal is reported instead of a planted entry.
	staged, stagedErr := target.Dir.Stat(tmpName)
	if stagedErr != nil || !sameFileIdentity(staged, replacementInfo) {
		return refuseFileResponse(errors.New("staged replacement changed before install"))
	}

	if err := target.Dir.ReplaceTo(tmpName, target.Dir, target.Name); err != nil {
		return err
	}
	removeTmp = false
	target.installed = true
	target.replacementInfo = replacementInfo
	if err := syncCleanParent(target.Dir); err != nil {
		return fmt.Errorf("replacement installed but directory sync failed: %w", err)
	}
	return nil
}

func createCleanTempFile(dir *safepath.Dir) (*os.File, string, error) {
	for i := 0; i < 100; i++ {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, "", fmt.Errorf("random temp name: %w", err)
		}
		name := ".csm-clean-" + hex.EncodeToString(raw[:])
		file, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return file, name, nil
	}
	return nil, "", fmt.Errorf("could not allocate temp file name")
}

func verifyCleanTargetUnchanged(target *cleanTarget) error {
	file, err := target.Dir.OpenFile(target.Name, os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open target before rename: %w", fileResponseSourceError(err))
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat target before rename: %w", err)
	}
	if !info.Mode().IsRegular() {
		return refuseFileResponse(fmt.Errorf("refusing non-regular target before rename (mode=%v)", info.Mode()))
	}
	if !sameCleanFileState(info, target.Info) {
		return refuseFileResponse(errors.New("file changed during cleaning"))
	}
	// An edit can keep the size and restore the time.
	if len(target.original) > 0 {
		if err := requireScannedHead(file, target.original); err != nil {
			return refuseFileResponse(fmt.Errorf("file changed during cleaning: %w", err))
		}
	}
	return nil
}

// sameCleanFileState also compares mode and owner, so a permission change
// made while the replacement was staged is not overwritten.
func sameCleanFileState(a, b os.FileInfo) bool {
	if !sameFileIdentity(a, b) || !sameCleanContentShape(a, b) || a.Mode() != b.Mode() {
		return false
	}
	as, aok := a.Sys().(*syscall.Stat_t)
	bs, bok := b.Sys().(*syscall.Stat_t)
	return aok && bok && as.Uid == bs.Uid && as.Gid == bs.Gid
}

func sameCleanContentShape(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func cleanReplacementMode(mode os.FileMode) os.FileMode {
	return mode & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

// packageListingFunc reports whether the official WordPress core or plugin
// release that path belongs to ships it. A known absence requires trusted
// installation provenance; a tenant-selected release cannot supply it.
type packageListingFunc func(path string) (listed, known bool)

// packageListing is unset until the daemon provides its checksum cache.
var packageListing atomic.Pointer[packageListingFunc]

// SetPackageListing supplies the official file lists of WordPress releases.
func SetPackageListing(fn func(path string) (listed, known bool)) {
	if fn == nil {
		packageListing.Store(nil)
		return
	}
	listing := packageListingFunc(fn)
	packageListing.Store(&listing)
}

// notShippedByRelease accepts only a definitive absence from the provider.
// A manifest miss is known only with an authenticated release header.
func notShippedByRelease(path string) bool {
	listing := packageListing.Load()
	if listing == nil {
		return false
	}
	listed, known := (*listing)(path)
	return known && !listed
}

// shippedByRelease accepts only a definitive listing from the provider.
func shippedByRelease(path string) bool {
	listing := packageListing.Load()
	if listing == nil {
		return false
	}
	listed, known := (*listing)(path)
	return known && listed
}

// ShouldCleanInsteadOfQuarantine returns true if the file should be cleaned
// (surgical removal) instead of quarantined (full removal).
// WP core files and plugin files are better cleaned - removing them breaks the site.
// Unknown standalone files (droppers, webshells) should be quarantined.
// Package paths stay with the cleaner unless the provider can prove the
// file does not belong to the installed site; manifest misses alone cannot.
func ShouldCleanInsteadOfQuarantine(path string) bool {
	// Keep core paths with the cleaner whenever membership is uncertain.
	if strings.Contains(path, "/wp-includes/") || strings.Contains(path, "/wp-admin/") {
		return !notShippedByRelease(path)
	}
	// Plugin/theme main files - clean to preserve functionality
	if strings.Contains(path, "/wp-content/plugins/") || strings.Contains(path, "/wp-content/themes/") {
		// But not if the file itself is the malware (h4x0r.php inside a theme)
		name := strings.ToLower(filepath.Base(path))
		if isWebshellName(name) {
			return false // quarantine this - it's a standalone webshell
		}
		return !notShippedByRelease(path)
	}
	// Everything else - quarantine
	return false
}

// cleanLeavesNothing reports whether cleaned content keeps nothing of the
// file: no PHP code and no page output, only PHP tags, comments, statement
// separators and whitespace.
func cleanLeavesNothing(content string) bool {
	inPHP := false
	for i := 0; i < len(content); {
		if isPHPSpace(content[i]) {
			i++
			continue
		}
		if !inPHP {
			if i+5 > len(content) || !strings.EqualFold(content[i:i+5], "<?php") ||
				i+5 < len(content) && !isPHPOpenTagSpace(content[i+5]) {
				return false
			}
			inPHP = true
			i += 5
			continue
		}
		switch {
		case strings.HasPrefix(content[i:], "?>"):
			inPHP = false
			i += 2
		case strings.HasPrefix(content[i:], "/*"):
			end := strings.Index(content[i+2:], "*/")
			if end < 0 {
				return false
			}
			i += end + 4
		case isPHPLineCommentStart(content, i):
			i = skipPHPLineComment(content, i)
		case content[i] == ';':
			i++
		default:
			return false
		}
	}
	return true
}

// phpWithoutOutput reports whether src has only whitespace outside long-tag
// PHP regions. It does not evaluate output from PHP statements. Short and echo
// tags stay for review. Use the lexer boundary, not its mask: the mask also
// removes line comments ending at a closing tag and loses tag positions.
func phpWithoutOutput(src string) bool {
	var code strings.Builder
	for i := 0; i < len(src); {
		if isPHPSpace(src[i]) {
			i++
			continue
		}
		if i+5 > len(src) || !strings.EqualFold(src[i:i+5], "<?php") ||
			i+5 < len(src) && !isPHPOpenTagSpace(src[i+5]) {
			return false
		}
		i = copyPHPModeRegion(&code, src, i+5)
	}
	return true
}

// removeIncludeInjections removes @include lines that load malicious files.
// Catches:
// - @include("/tmp/...") - literal paths to temp dirs
// - @include(base64_decode("...")) - encoded includes
// - @include($var) where $var is built from obfuscated strings nearby
func removeIncludeInjections(content string) (string, []string) {
	var removals []string
	lines := strings.Split(content, "\n")
	drop := map[int]bool{}

	for i, line := range lines {
		if cleanRegexpMaliciousInclude.MatchString(line) {
			removals = append(removals, fmt.Sprintf("removed @include injection: %s", trimCleanRemovalLine(line)))
			drop[i] = true
			continue
		}

		// Variable-based @include - check surrounding context for obfuscation
		if cleanRegexpVarInclude.MatchString(line) {
			context := getLineContext(lines, i, 3)
			contextLower := strings.ToLower(context)
			isObfuscated := strings.Contains(contextLower, "base64_decode") ||
				strings.Contains(contextLower, "str_rot13") ||
				strings.Contains(contextLower, "chr(") ||
				strings.Contains(contextLower, `"\x`) ||
				strings.Count(contextLower, ". ") > 5 // heavy string concatenation
			if isObfuscated {
				removals = append(removals, fmt.Sprintf("removed obfuscated @include: %s", trimCleanRemovalLine(line)))
				drop[i] = true
			}
		}
	}

	return withoutPHPLines(content, lines, drop), removals
}

// Each assigned name needs a search through the rest of the file.
const cleanMaxNames = 50

// withoutPHPLines returns content without the given lines. A line that starts
// or ends PHP code keeps its tags and page text. Content comes back unchanged,
// for surgicalClean to refuse, when PHP would read the rest differently.
func withoutPHPLines(content string, lines []string, drop map[int]bool) string {
	if len(drop) == 0 {
		return content
	}
	code := phpCodeBytes(content)
	views := phpShortTagViews(content)
	longTagCode := phpCodeBytes(views[len(views)-1])
	executable := stripPHPCommentsFromCode(phpCodeRegions(content))
	plain := stripPHPStringsFromCode(executable)
	var kept []byte
	var keptCode []bool
	var keptPHP []byte
	assigned := make(map[string]bool)
	mixed := false
	end := -1
	for i, line := range lines {
		start := end + 1
		end = start + len(line)
		if drop[i] {
			// The server's short tag setting decides what is code here.
			if long := longTagCode[start:end]; slices.Contains(long, true) && !slices.Equal(long, code[start:end]) {
				return content
			}
			// A split chain is one statement. Read it in the lexer state
			// of the entire file, including comments and multiline strings.
			keepUntil := start
			if !drop[i-1] {
				stop := end
				for j := i + 1; drop[j]; j++ {
					stop += 1 + len(lines[j])
				}
				// A function declaration can share the assignment line.
				if decl := strings.TrimLeft(plain[start:end], " \t"); phpDeclarationRe.MatchString(decl) {
					if brace := strings.IndexByte(decl, '{'); brace >= 0 {
						keepUntil = end - len(decl) + brace + 1
					}
				}
				if !startsPHPStatement(executable[:keepUntil]) ||
					!isolatedPHPRemoval(executable[keepUntil:stop], plain[keepUntil:stop], assigned) {
					mixed = true
				}
			}
			pos := len(kept)
			for at := start; at < end; at++ {
				if at < keepUntil || !code[at] {
					kept = append(kept, content[at])
					keptCode = append(keptCode, code[at])
					keptPHP = append(keptPHP, executable[at])
				}
			}
			text := strings.TrimSpace(string(kept[pos:]))
			if text != "" && len(kept)-pos == len(line) {
				return content
			}
			if text == "" || strings.HasPrefix(text, "<?") && strings.HasSuffix(text, "?>") && cleanLeavesNothing(text) {
				kept, keptCode, keptPHP = kept[:pos], keptCode[:pos], keptPHP[:pos]
				continue
			}
		} else {
			kept = append(kept, line...)
			keptCode = append(keptCode, code[start:end]...)
			keptPHP = append(keptPHP, executable[start:end]...)
		}
		if end < len(content) {
			kept = append(kept, '\n')
			keptCode = append(keptCode, code[end])
			keptPHP = append(keptPHP, executable[end])
		}
	}
	result := string(kept)
	// As with a whole block, bound the number of lookups in the file.
	if len(assigned) > cleanMaxNames {
		return content
	}
	for name := range assigned {
		if phpNameIn(result, name) {
			return content
		}
	}
	if mixed && !cleanLeavesNothing(result) || !slices.Equal(keptCode, phpCodeBytes(result)) ||
		string(keptPHP) != stripPHPCommentsFromCode(phpCodeRegions(result)) {
		return content
	}
	return result
}

func startsPHPStatement(before string) bool {
	before = strings.TrimRight(before, " \t\r\n\v\f")
	return before == "" || strings.ContainsAny(before[len(before)-1:], ";{}")
}

// A signature selects candidate lines, never the surrounding statements.
// Accept a complete call, or a constructed value and its own call.
func isolatedPHPRemoval(code, plain string, assigned map[string]bool) bool {
	code = trimCleanRemovalLine(code)
	plain = strings.Trim(trimCleanRemovalLine(plain), "; \t\r\n")
	if plain == "" || strings.ContainsAny(plain, "{}") {
		return false
	}
	stmt, rest, _ := strings.Cut(plain, ";")
	stmt, rest = strings.TrimSpace(stmt), strings.TrimSpace(rest)
	if cleanRegexpMaliciousInclude.MatchString(code) || cleanRegexpVarInclude.MatchString(code) ||
		cleanRegexpInlineEval.MatchString(stmt) || standaloneExec(stmt+";") {
		return rest == "" && completePHPCall(stmt) && !phpAssignmentRe.MatchString(stmt)
	}

	left, value, assignment := strings.Cut(stmt, "=")
	if !assignment {
		// A short echo tag can hold just the decoder itself.
		return rest == "" && cleanRegexpMultiB64.MatchString(stmt) &&
			strings.HasPrefix(strings.ToLower(stmt), "base64_decode") && completePHPCall(stmt)
	}
	value = strings.TrimSpace(value)
	if strings.HasPrefix(left, "$GLOBALS[") && cleanRegexpHexVar.MatchString(code) {
		return rest == "" && completePHPCall(value) &&
			(standaloneExec(value+";") || strings.HasPrefix(strings.ToLower(value), "base64_decode"))
	}
	name, ok := singlePHPVariableExpr(left)
	if !ok {
		return false
	}
	if chain := cleanRegexpChrChain.FindString(value); chain != "" && chain == value {
		// The chain strategy already checked the first use in this scope.
		if rest == "" {
			return true
		}
	} else {
		if !completePHPCall(value) {
			return false
		}
		open := strings.IndexByte(value, '(')
		switch strings.ToLower(strings.TrimSpace(value[:open])) {
		case "base64_decode":
			if !cleanRegexpMultiB64.MatchString(value) {
				return false
			}
		case "pack":
			if rest == "" || !cleanRegexpPackHex.MatchString(code) {
				return false
			}
		default:
			return false
		}
	}
	assigned[name] = true
	return rest == "" || runsDecodedValue(rest+";", "$"+name)
}

func completePHPCall(stmt string) bool {
	open := strings.IndexByte(stmt, '(')
	return open > 0 && matchingParen(stmt, open) == len(stmt)-1
}

// phpCodeBytes marks the bytes of content that are PHP code. Its tags are not,
// except those of an echo block, which would be invalid without its value.
func phpCodeBytes(content string) []bool {
	marked := make([]bool, len(content))
	var code strings.Builder
	for i := 0; ; {
		open := strings.Index(content[i:], "<?")
		if open < 0 {
			return marked
		}
		tag := i + open
		start := tag + 2
		rest := content[start:]
		echo := strings.HasPrefix(rest, "=")
		if len(rest) > 3 && strings.EqualFold(rest[:3], "php") && isPHPOpenTagSpace(rest[3]) {
			start += 4
		}
		i = copyPHPModeRegion(&code, content, start)
		end := i
		if echo {
			start = tag
		} else if i-2 >= start && content[i-2:i] == "?>" {
			end -= 2
		}
		for ; start < end; start++ {
			marked[start] = true
		}
	}
}

func trimCleanRemovalLine(line string) string {
	return strings.TrimFunc(line, func(r rune) bool {
		return r == '\x00' || unicode.IsSpace(r)
	})
}

// suspectFirstBlock returns the "?><?php" that ends the first PHP block of
// content when that block looks obfuscated, or nil. Ordinary PHP that decodes
// something looks the same, so this alone proves no injection.
func suspectFirstBlock(content string) []int {
	trimmed := strings.TrimSpace(content)
	// PHP open tags are case-insensitive (<?php, <?PHP, <?Php all execute), so
	// match without lowercasing the whole file.
	if len(trimmed) < 5 || !strings.EqualFold(trimmed[:5], "<?php") {
		return nil
	}

	if !cleanRegexpCloseOpen.MatchString(content) {
		return nil
	}
	regions := phpCodeRegions(content)
	var loc []int
	for _, boundary := range cleanRegexpCloseOpen.FindAllStringIndex(content, -1) {
		if regions[boundary[0]] == ';' {
			loc = boundary
			break
		}
	}
	if loc == nil || loc[1] < len(content) && !isPHPOpenTagSpace(content[loc[1]]) {
		return nil
	}

	prefix := content[:loc[0]]
	prefixLower := strings.ToLower(prefix)

	// Check if the prefix contains malicious patterns
	hasMaliciousPatterns := strings.Contains(prefixLower, "eval(") ||
		strings.Contains(prefixLower, "base64_decode") ||
		strings.Contains(prefixLower, "gzinflate") ||
		strings.Contains(prefixLower, "str_rot13") ||
		strings.Contains(prefixLower, "@include")

	// Low entropy and no long encoded strings - likely legitimate code
	if !hasMaliciousPatterns || shannonEntropy(prefix) < 4.5 && !containsLongEncodedString(prefix, 100) {
		return nil
	}
	return loc
}

// removePrependInjection removes a first PHP block that is nothing but an
// injection. A block with any other statement, page output or a WordPress
// header stays; the other strategies remove the injected statement from it.
func removePrependInjection(content string) (string, []string) {
	loc := suspectFirstBlock(content)
	if loc == nil {
		return content, nil
	}
	prefix := content[:loc[0]]
	code := PHPExecutableCode(prefix)
	if !phpWithoutOutput(prefix) || cleanRegexpWPHeader.MatchString(prefix) ||
		!standaloneExec(code) && !holdsOnlyInjection(code, content[loc[1]:]) {
		return content, nil
	}

	// PHP consumes one line ending with the closing tag. All other
	// whitespace outside this block is page output.
	start := strings.Index(prefix, "<?")
	rest := content[loc[0]+2:]
	rest = strings.TrimPrefix(strings.TrimPrefix(rest, "\r"), "\n")
	cleaned := content[:start] + rest
	return cleaned, []string{fmt.Sprintf("removed %d-byte prepend injection (entropy: %.2f)", len(content)-len(cleaned), shannonEntropy(prefix))}
}

var (
	phpWordRe       = regexp.MustCompile(`\$?` + phpName)
	phpAssignmentRe = regexp.MustCompile(`(` + phpVariableName + `)\s*[.?+*/|&^-]*=(?:[^=>]|$)`)
	phpFunctionRe   = regexp.MustCompile(`(?i)\bfunction\s+(` + phpName + `)`)
	// Constructs whose effect on other code this check does not follow.
	phpUntrackedRe = regexp.MustCompile("`" + `|\$\s*[${]|\]\s*[.+]?=(?:[^=>]|$)`)
	// Injections hide their errors this way. Other settings belong to the site.
	hideErrorsRe  = regexp.MustCompile(`(?i)\b(?:error_reporting\s*\(\s*0\s*\)|ini_set\s*\(\s*['"](?:display_errors|error_log|log_errors)['"]\s*,[^()]*\))`)
	literalPathRe = regexp.MustCompile(`^[\s(]*(?:'[^']*'|"[^"$]*")[\s)]*$`)
	escapedByteRe = regexp.MustCompile(`\\(?:[0-7]{2}|x[0-9a-fA-F])`)

	// All that a block may use besides its own names to count as an injection.
	injectionWords = map[string]bool{
		"array": true, "as": true, "else": true, "elseif": true, "empty": true, "false": true, "for": true, "foreach": true,
		"function": true, "if": true, "include": true, "include_once": true, "isset": true, "null": true, "true": true, "while": true,
		"assert": true, "create_function": true, "eval": true,
		"base64_decode": true, "chr": true, "count": true, "gzinflate": true, "gzuncompress": true, "hex2bin": true, "implode": true,
		"ord": true, "pack": true, "rawurldecode": true, "str_replace": true, "str_rot13": true, "strlen": true, "strrev": true,
		"strtr": true, "substr": true, "urldecode": true,
	}
)

// holdsOnlyInjection reports whether a PHP block runs hidden code and holds
// nothing the site could need: it calls only decoders, and every variable and
// function it makes is used up inside it and not named in rest.
func holdsOnlyInjection(code, rest string) bool {
	// The limit is that of cleanedContentJudged.
	if len(code) > phpContentReadSize+phpContentTailSize || !codeNeedsReview(code) {
		return false
	}
	for from := 0; ; {
		start, end, ok := nextIncludeExpression(code, from)
		if !ok {
			break
		}
		path := code[start:end]
		if !literalPathRe.MatchString(path) || !escapedByteRe.MatchString(path) && !outsideSitePathRe.MatchString(path) {
			return false
		}
		from = end
	}
	calls := stripPHPStringsFromCode(hideErrorsRe.ReplaceAllString(code, ""))
	if strings.Contains(code, "`") || phpUntrackedRe.MatchString(calls) {
		return false
	}
	// Uses left over once the ones that only define the name are taken away.
	uses, words := map[string]int{}, map[string]bool{}
	for _, m := range phpFunctionRe.FindAllStringSubmatch(calls, -1) {
		name := strings.ToLower(m[1])
		words[name], words["return"] = true, true
		uses[name]--
	}
	for _, m := range phpAssignmentRe.FindAllStringSubmatch(calls, -1) {
		uses[strings.ToLower(m[1])]--
	}
	for _, word := range phpWordRe.FindAllString(calls, -1) {
		word = strings.ToLower(word)
		switch {
		case word[0] == '$' || words[word]:
			uses[word]++
		case word[0] < '0' || word[0] > '9':
			if !injectionWords[word] {
				return false
			}
		}
	}
	// Each name is looked up in the whole file; an injection needs few.
	if len(uses) > cleanMaxNames {
		return false
	}
	rest = strings.ToLower(rest)
	for name, n := range uses {
		if strings.HasPrefix(name, "$") && isRequestSuperglobalVariable(name[1:]) {
			continue
		}
		if n <= 0 || phpNameIn(rest, strings.TrimPrefix(name, "$")) {
			return false
		}
	}
	return true
}

// phpNameIn reports whether text uses name as a variable, a function or a
// quoted name, as compact() and callbacks do.
func phpNameIn(text, name string) bool {
	for from := 0; ; {
		at := strings.Index(text[from:], name)
		if at < 0 {
			return false
		}
		start := from + at
		from = start + len(name)
		if from < len(text) && isPHPIdentifierPart(text[from]) || start > 0 && isPHPIdentifierPart(text[start-1]) {
			continue
		}
		next := skipPHPWhitespace(text, from)
		if start > 0 && strings.IndexByte("$'\"{", text[start-1]) >= 0 || next < len(text) && text[next] == '(' {
			return true
		}
	}
}

// removeAppendInjection removes malicious code appended after the end of
// legitimate PHP content. Handles both files with closing ?> and files
// without (PSR-12 style).
func removeAppendInjection(content string) (string, []string) {
	var removals []string

	// Case 1: File has closing ?> with malicious code after it
	if start := appendedCodeStart(content); start >= 0 {
		cleaned := content[:start]
		removals = append(removals, fmt.Sprintf("removed %d-byte append injection (after ?>)", len(content)-start))
		return cleaned, removals
	}

	// Case 2: PSR-12 style file (no closing ?>) - check if there's a malicious
	// block appended at the very end, separated by multiple newlines
	lines := strings.Split(content, "\n")
	if len(lines) < 5 {
		return content, nil
	}

	// Check last 10 lines for injected code block
	startCheck := len(lines) - 10
	if startCheck < 0 {
		startCheck = 0
	}

	blankLineIdx := -1
	for i := startCheck; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" && blankLineIdx < 0 {
			blankLineIdx = i
		}
	}

	if blankLineIdx >= 0 {
		tailBlock := strings.Join(lines[blankLineIdx:], "\n")
		tailLower := strings.ToLower(tailBlock)
		if strings.Contains(tailLower, "eval(") && strings.Contains(tailLower, "base64_decode") {
			cleaned := strings.Join(lines[:blankLineIdx], "\n") + "\n"
			// A blank line alone cannot separate an injection from site
			// code. An empty result goes to whole-file review above.
			if !cleanLeavesNothing(cleaned) {
				start := len(content) - len(tailBlock)
				code := PHPExecutableCode(content)
				if !startsPHPStatement(code[:start]) || code[start:] != tailBlock || !standaloneDecodedCall(tailBlock) {
					return content, nil
				}
			}
			removals = append(removals, fmt.Sprintf("removed %d-byte PSR-12 append injection", len(tailBlock)))
			return cleaned, removals
		}
	}

	return content, nil
}

// phpShortTagViews returns content as PHP reads it with short_open_tag on
// and, where that differs, with it off. Offsets are the same in both.
func phpShortTagViews(content string) []string {
	var masked []byte
	var code strings.Builder
	for i := 0; ; {
		open := strings.Index(content[i:], "<?")
		if open < 0 {
			break
		}
		tag := i + open
		i = tag + 2
		switch rest := content[i:]; {
		case strings.HasPrefix(rest, "="):
		case len(rest) >= 3 && strings.EqualFold(rest[:3], "php") && (len(rest) == 3 || isPHPOpenTagSpace(rest[3])):
		default:
			if masked == nil {
				masked = []byte(content)
			}
			masked[tag+1] = ' '
			continue
		}
		i = copyPHPModeRegion(&code, content, i)
	}
	if masked == nil {
		return []string{content}
	}
	return []string{content, string(masked)}
}

// phpCloseTagEnds returns the offsets after the last two "?>" that end PHP
// code, or -1. One inside a string or block comment ends nothing.
func phpCloseTagEnds(content string) (previous, last int) {
	previous, last = -1, -1
	var code strings.Builder
	for i := 0; ; {
		open := strings.Index(content[i:], "<?")
		if open < 0 {
			return previous, last
		}
		start := i + open + 2
		i = copyPHPModeRegion(&code, content, start)
		if i-2 < start || content[i-2:i] != "?>" {
			return previous, last
		}
		previous, last = last, i
	}
}

const (
	phpExecNames = `eval|exec|passthru|pcntl_exec|popen|proc_open|shell_exec|system`
	// Group 1 is set when the name is a method, a variable or a declaration.
	phpNotAFunction = `(\bfunction\s+&?\s*|(?:->|::)\s*|\$)?\b`
	phpName         = `[\w\x{80}-\x{10FFFF}]+`
	phpVariableName = `\$` + phpName
)

var (
	appendedExecRe    = regexp.MustCompile(`(?i)^\s*@?\s*\\?(` + phpExecNames + `)\s*\(`)
	appendedDecoderRe = regexp.MustCompile(`(?i)^\s*(?:(` + phpVariableName + `)\s*=\s*)?(?:base64_decode|gzinflate)\s*\(\s*(?:'[^']*'|"[^"]*")\s*\)\s*;\s*`)
	decodedCallRe     = regexp.MustCompile(`(?i)^(` + phpVariableName + `|eval)\s*\(`)
	appendedVarCallRe = regexp.MustCompile(phpVariableName + `\s*\(`)

	// Calls that run, load or write what only the running site can name.
	reviewCallRe = regexp.MustCompile(`(?i)` + phpNotAFunction + `(?:` + phpExecNames +
		`|array_filter|array_map|array_reduce|array_walk|assert|call_user_func|call_user_func_array|copy|create_function|file_put_contents` +
		`|fputs|fwrite|iterator_apply|move_uploaded_file|preg_replace_callback|register_shutdown_function|register_tick_function` +
		`|reflectionfunction|rename|symlink|uasort|uksort|usort)\s*\(`)
	// The same for a call through a value. Group 1 is a cast, which is no call.
	reviewValueCallRe = regexp.MustCompile(`(?i)(\(\s*(?:array|bool|boolean|double|float|int|integer|object|string)\s*)?\)\s*\(` +
		`|\]\s*\(|\}\(|(?:->|::|\$)\s*\{[^;]*\}\s*\(|` + phpVariableName + `\s*\(|\buse\s+function\b`)
	// Group 1 names a function. Group 2 is set for a class without a name, which
	// runs where it stands.
	phpDeclarationRe = regexp.MustCompile(`(?i)^(?:function\s+&?\s*(` + phpName + `)\s*\(` +
		`|(class\s*(?:[({]|\s(?:extends|implements)\b))` +
		`|(?:class|enum|interface|trait)\s+` + phpName + `[\s\w\\,:\x{80}-\x{10FFFF}]*\{)`)
	phpNamedCallRe     = regexp.MustCompile(`(` + phpName + `)\s*\(`)
	phpInterpolationRe = regexp.MustCompile(`(?:\{\$|\$\{)[^}]*`)

	// A path of literals and WordPress path helpers, to a page source file.
	judgedIncludeRe = regexp.MustCompile(`(?i)^(?:[\s().,\d]|'[^'\\]*'|"[^"\\$]*"` +
		`|\b(?:ABSPATH|DIRECTORY_SEPARATOR|STYLESHEETPATH|TEMPLATEPATH|WPINC|WP_CONTENT_DIR|WP_PLUGIN_DIR|__DIR__|__FILE__)\b` +
		`|\b(?:dirname|get_parent_theme_file_path|get_stylesheet_directory|get_template_directory|get_theme_file_path|locate_template|plugin_dir_path)\s*\()+$`)
	includeLiteralJoinRe = regexp.MustCompile(`['"][\s().]*['"]`)
	pageSourceEndRe      = regexp.MustCompile(`(?i)\.(?:html?|inc|php|phtml|tpl)['"][\s)]*$`)
	outsideSitePathRe    = regexp.MustCompile(`/(?:tmp|dev/shm)[/'"]|://`)
)

func callsFunction(re *regexp.Regexp, code string) bool {
	for _, call := range re.FindAllStringSubmatchIndex(code, -1) {
		if call[2] < 0 {
			return true
		}
	}
	return false
}

// appendedCodeStart returns where injected code starts after the last closing
// tag of content, or -1. Templates often end in a PHP block of their own, and
// page scripts also call exec() and eval().
func appendedCodeStart(content string) int {
	for _, view := range phpShortTagViews(content) {
		_, closed := phpCloseTagEnds(view)
		if closed < 0 {
			continue
		}
		tail := view[closed:]
		open := strings.Index(content[closed:], "<?")
		if open < 0 {
			// A pasted decoder is text. Never consume prose around it.
			if m := appendedDecoderRe.FindString(tail); m != "" && len(m) == len(tail) {
				return closed + len(tail) - len(strings.TrimLeft(tail, " \t\r\n"))
			}
			continue
		}
		// A signal anywhere in the block does not identify its boundaries.
		// Only remove a standalone call or a decoder and its own call.
		code := PHPExecutableCode(tail)
		if standaloneExec(code) || standaloneDecodedCall(code) {
			// A short tag can start a comment enclosing the entire call.
			// Remove that wrapper with the call, but never consume text
			// or site code when the two readings disagree.
			if open != strings.Index(tail, "<?") && strings.TrimSpace(PHPExecutableCode(content[closed:])) != "" {
				continue
			}
			return closed + open
		}
	}
	return -1
}

func standaloneExec(code string) bool {
	m := appendedExecRe.FindStringSubmatch(code)
	if m == nil {
		return false
	}
	args, ok := standaloneCallArgs(code, len(m[0])-1)
	if !ok || phpAssignmentRe.MatchString(stripPHPStringsFromCode(args)) {
		return false
	}
	// A site can run a command computed by its own code. Leave that
	// decision to the operator unless the argument reads request data.
	return strings.EqualFold(m[1], "eval") || containsRequestSuperglobalExpression(args) ||
		len(args) >= 2 && isPHPQuote(args[0]) && skipPHPString(args, 0) == len(args)-1 && !strings.Contains(args, "$")
}

func standaloneCallArgs(code string, open int) (string, bool) {
	end := matchingParen(code, open)
	if end == len(code) || strings.TrimSpace(code[end+1:]) != ";" {
		return "", false
	}
	return strings.TrimSpace(code[open+1 : end]), true
}

func standaloneDecodedCall(code string) bool {
	m := appendedDecoderRe.FindStringSubmatch(code)
	if m == nil || m[1] == "" {
		return false
	}
	return runsDecodedValue(code[len(m[0]):], m[1])
}

func runsDecodedValue(rest, variable string) bool {
	call := decodedCallRe.FindStringSubmatch(rest)
	if call == nil {
		return false
	}
	args, ok := standaloneCallArgs(rest, len(call[0])-1)
	return ok && (call[1] == variable || strings.EqualFold(call[1], "eval") && args == variable)
}

// A harmless footer cannot vouch for the code in preceding blocks.
func tailNeedsReview(content string) bool {
	code := PHPExecutableCode(content)
	previous, last := phpCloseTagEnds(content)
	if last >= 0 && !strings.Contains(content[last:], "<?") {
		last = previous
	}
	// In an appended block even declarations need review.
	if last >= 0 && codeNeedsReview(code[last:]) {
		return true
	}
	return codeNeedsReview(phpCodeRunOnLoad(code))
}

// phpCodeRunOnLoad blanks the named functions and classes in code, because
// plugins include computed paths there. A function that the rest of the code
// calls by name stays. Code it cannot split comes back whole.
func phpCodeRunOnLoad(code string) string {
	type span struct{ start, end int }
	functions := map[string][]span{}
	loaded := []byte(code)
	for i := 0; i < len(code); i++ {
		if end := phpStringEnd(code, i); end > i {
			i = end - 1
			continue
		}
		if i > 0 && (isPHPIdentifierPart(code[i-1]) || strings.IndexByte("$:>", code[i-1]) >= 0) {
			continue
		}
		m := phpDeclarationRe.FindStringSubmatch(code[i:min(i+1024, len(code))])
		if m == nil {
			continue
		}
		end, ok := phpDeclarationEnd(code, i)
		if !ok {
			return code
		}
		if m[2] != "" {
			i = end - 1
			continue
		}
		if m[1] != "" {
			name := strings.ToLower(m[1])
			functions[name] = append(functions[name], span{i, end})
		}
		for ; i < end; i++ {
			loaded[i] = ' '
		}
		i--
	}
	// Walk reachable functions once, including mutually recursive ones.
	pending := []string{string(loaded)}
	for len(pending) > 0 && len(functions) > 0 {
		part := pending[0]
		pending = pending[1:]
		for _, call := range phpNamedCallRe.FindAllStringSubmatch(stripPHPStringsFromCode(part), -1) {
			name := strings.ToLower(call[1])
			for _, body := range functions[name] {
				copy(loaded[body.start:body.end], code[body.start:body.end])
				pending = append(pending, code[body.start:body.end])
			}
			delete(functions, name)
		}
	}
	return string(loaded)
}

// phpDeclarationEnd returns the offset after the body of the declaration at
// start, or false when the body does not close.
func phpDeclarationEnd(code string, start int) (int, bool) {
	depth := 0
	for i := start; i < len(code); i++ {
		if end := phpStringEnd(code, i); end > i {
			i = end - 1
			continue
		}
		switch code[i] {
		case '(', '{':
			depth++
		case ')':
			depth--
		case '}':
			if depth--; depth <= 0 {
				return i + 1, depth == 0
			}
		case ';':
			if depth <= 0 {
				return 0, false
			}
		}
	}
	return 0, false
}

// phpStringEnd returns the offset after the string or heredoc at i, or i.
func phpStringEnd(code string, i int) int {
	if label, body, ok := phpHeredocOpen(code, i); ok {
		return phpHeredocEnd(code, body, label)
	}
	if isPHPQuote(code[i]) || code[i] == '`' {
		return min(skipPHPString(code, i)+1, len(code))
	}
	return i
}

func codeNeedsReview(code string) bool {
	for i := 0; i < len(code); i++ {
		if code[i] == '`' {
			return true
		}
		var end int
		if label, body, ok := phpHeredocOpen(code, i); ok {
			end = phpHeredocEnd(code, body, label)
		} else if isPHPQuote(code[i]) {
			end = skipPHPString(code, i) + 1
		} else {
			continue
		}
		if next := skipPHPWhitespace(code, end); next < len(code) && code[next] == '(' {
			return true
		}
		if code[i] != '\'' {
			for _, inner := range phpInterpolationRe.FindAllString(code[i:end], -1) {
				// Nothing legitimate nests this deep, and recursion must end.
				if strings.Contains(inner[2:], "{") || codeNeedsReview(inner[2:]) || appendedVarCallRe.MatchString(inner) {
					return true
				}
			}
		}
		i = end - 1
	}
	for from := 0; ; {
		start, end, ok := nextIncludeExpression(code, from)
		if !ok {
			break
		}
		if !includeJudged(code[start:end]) {
			return true
		}
		from = end
	}
	calls := stripPHPStringsFromCode(code)
	return callsFunction(reviewCallRe, calls) || callsFunction(reviewValueCallRe, calls)
}

func includeJudged(path string) bool {
	return judgedIncludeRe.MatchString(path) && pageSourceEndRe.MatchString(path) &&
		!outsideSitePathRe.MatchString(includeLiteralJoinRe.ReplaceAllString(path, ""))
}

// removeInlineEvalInjections removes single-line eval(base64_decode("..."));
// injections that are inserted as standalone lines in PHP files.
func removeInlineEvalInjections(content string) (string, []string) {
	var removals []string
	mixed := false
	var executable string
	offset := 0
	lines := strings.Split(content, "\n")
	drop := map[int]bool{}

	for i, line := range lines {
		start := offset
		offset += len(line) + 1
		trimmedLine := strings.TrimSpace(line)
		// Strip /* ... */ block comments and trailing // / # comments
		// before matching. Attackers wedge comments between the keyword
		// and the open paren ("@eval/*x*/(base64_decode(...))") to slip
		// past a strict regex; the cleaner has to see the line the way
		// the PHP tokenizer does, not byte-for-byte.
		normalized := stripPHPComments(trimmedLine)
		if cleanRegexpInlineEval.MatchString(normalized) {
			// Length gate stays on the ORIGINAL line so a short legitimate
			// eval() does not get sucked into the removal path.
			if len(trimmedLine) > 50 {
				// A line that looks like PHP can be page text or part of
				// a multiline comment or string. Check its original context.
				if executable == "" {
					executable = stripPHPStringsFromCode(PHPExecutableCode(content))
				}
				if !cleanRegexpInlineEval.MatchString(executable[start : start+len(line)]) {
					continue
				}
				open := strings.IndexByte(normalized, '(')
				if _, ok := standaloneCallArgs(normalized, open); !ok {
					mixed = true
				}
				removals = append(removals, fmt.Sprintf("removed inline eval injection (%d chars)", len(trimmedLine)))
				drop[i] = true
			}
		}
	}

	result := withoutPHPLines(content, lines, drop)
	if mixed && !cleanLeavesNothing(result) {
		return content, nil
	}
	return result, removals
}

// stripPHPComments removes PHP comments while leaving quoted strings
// intact, so comment-looking payload data does not change the code the
// cleaner evaluates.
func stripPHPComments(line string) string {
	return strings.TrimSpace(stripPHPCommentsFromCode(line))
}

// --- Helper functions ---

// shannonEntropy calculates the Shannon entropy of a string.
// Obfuscated/encoded code typically has entropy > 5.0.
// Normal PHP code typically has entropy 4.0-4.5.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	freq := make(map[byte]float64)
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}

	length := float64(len(s))
	entropy := 0.0
	for _, count := range freq {
		p := count / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// containsLongEncodedString checks if the text contains a long base64-like
// string (alphanumeric + /+ without spaces).
func containsLongEncodedString(s string, minLength int) bool {
	if minLength <= 0 {
		return true
	}

	run := 0
	for i := 0; i < len(s); i++ {
		if isEncodedStringByte(s[i]) {
			run++
			if run >= minLength {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

func isEncodedStringByte(b byte) bool {
	return b >= 'A' && b <= 'Z' ||
		b >= 'a' && b <= 'z' ||
		b >= '0' && b <= '9' ||
		b == '+' || b == '/' || b == '='
}

// getLineContext returns N lines before and after the given line index.
func getLineContext(lines []string, idx, window int) string {
	start := idx - window
	if start < 0 {
		start = 0
	}
	end := idx + window + 1
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start:end], "\n")
}

// FormatCleanResult returns a human-readable summary of a clean operation.
func FormatCleanResult(r CleanResult) string {
	if r.Refused {
		return fmt.Sprintf("REFUSED to clean %s: %s", DisplayField(r.Path), DisplayField(r.Error))
	}
	if r.Error != "" {
		return fmt.Sprintf("FAILED to clean %s: %s", DisplayField(r.Path), DisplayField(r.Error))
	}
	if !r.Cleaned {
		return fmt.Sprintf("No changes made to %s", DisplayField(r.Path))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "CLEANED %s\n", DisplayField(r.Path))
	fmt.Fprintf(&b, "  Backup: %s\n", DisplayField(r.BackupPath))
	for _, removal := range r.Removals {
		fmt.Fprintf(&b, "  - %s\n", DisplayField(removal))
	}
	return b.String()
}

// --- Strategy 5: Multi-layer base64 decode chains ---
// Catches: eval(base64_decode(base64_decode("...")))
// Catches: $x=base64_decode("...");$y=base64_decode($x);eval($y);
func removeMultiLayerBase64(content string) (string, []string) {
	var removals []string
	lines := strings.Split(content, "\n")
	drop := map[int]bool{}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) >= 80 && (cleanRegexpMultiB64.MatchString(trimmed) || cleanRegexpChainedB64.MatchString(trimmed)) {
			removals = append(removals, fmt.Sprintf("removed multi-layer base64 chain (%d chars)", len(trimmed)))
			drop[i] = true
		}
	}

	return withoutPHPLines(content, lines, drop), removals
}

// --- Strategy 6: chr()/pack() constructed code ---
// Catches: eval(chr(115).chr(121).chr(115)...);
// Catches: $f = pack("H*", "73797374656d"); $f($_POST['cmd']);
func removeChrPackInjections(content string) (string, []string) {
	var removals []string
	lines := strings.Split(content, "\n")

	// Find chr-chain spans across the full content first so multi-line
	// chains (chr(115)\n.chr(121)\n...) are recognized as one chain
	// instead of slipping past the per-line 5+ count.
	dropLine := make(map[int]bool)
	offsets := make([]int, len(lines))
	off := 0
	for i, line := range lines {
		offsets[i] = off
		off += len(line) + 1 // +1 for the newline strings.Split consumed
	}
	for _, span := range executedChrChains(content) {
		startLine, endLine := chrChainStatementLineRange(lines, offsets, span)
		for i := startLine; i <= endLine; i++ {
			dropLine[i] = true
		}
	}

	for i, line := range lines {
		if dropLine[i] {
			removals = append(removals, fmt.Sprintf("removed chr() chain injection (line %d, %d chars)", i+1, len(strings.TrimSpace(line))))
			continue
		}
		trimmed := strings.TrimSpace(line)

		if cleanRegexpPackHex.MatchString(trimmed) {
			lower := strings.ToLower(trimmed)
			// Only remove if combined with execution
			if strings.Contains(lower, "eval") || strings.Contains(lower, "$_") ||
				strings.Contains(lower, "system") || strings.Contains(lower, "exec") {
				removals = append(removals, fmt.Sprintf("removed pack() code construction (line %d)", i+1))
				dropLine[i] = true
			}
		}
	}

	return withoutPHPLines(content, lines, dropLine), removals
}

var (
	chrChainVarRe = regexp.MustCompile(`(` + phpVariableName + `)\s*\.?=[^=>;]*$`)
	// What stands before a value that a call runs, at once or after decoding.
	runsValueRe = regexp.MustCompile(`(?i)` + phpNotAFunction + `(?:` + phpExecNames + `|assert|call_user_func(?:_array)?|create_function)` +
		`\s*\(\s*(?:(?:base64_decode|gzinflate|gzuncompress|str_rot13|trim)?\s*\(\s*)*$`)
	parenthesizedRe  = regexp.MustCompile(`(?:^|[^\w\x{80}-\x{10FFFF}])\(\s*$`)
	calledAsResultRe = regexp.MustCompile(`^\s*\)\s*\(`)
	phpClosureRe     = regexp.MustCompile(`(?i)(?:^|[^$\w])(?:fn|function)\b`)
)

// executedChrChains returns the chr() chains in content whose value the file
// plainly runs. Site code builds character tables the same way, so any other
// chain stays, and the file needs review.
func executedChrChains(content string) [][]int {
	// Each chain is followed through its function, so hostile files need a limit.
	const maxChains = 100
	if len(content) > phpContentReadSize+phpContentTailSize {
		return nil
	}
	source := PHPExecutableCode(content)
	code := stripPHPStringsFromCode(source)
	var executed [][]int
	for _, span := range cleanRegexpChrChain.FindAllStringIndex(source, maxChains) {
		if chrChainExecuted(code, span[0], span[1]) {
			executed = append(executed, span)
		}
	}
	return executed
}

func chrChainExecuted(code string, start, end int) bool {
	statement := code[max(0, start-1024):start]
	statement = statement[strings.LastIndexAny(statement, ";{}")+1:]
	if callsFunction(runsValueRe, statement) || parenthesizedRe.MatchString(statement) && calledAsResultRe.MatchString(code[end:]) {
		return true
	}
	assigned := chrChainVarRe.FindStringSubmatch(statement)
	if assigned == nil {
		return false
	}
	scope := code[:end+phpScopeEnd(code[end:min(end+16<<10, len(code))])]
	from := end
	for range 100 {
		at := strings.Index(scope[from:], assigned[1])
		if at < 0 {
			return false
		}
		use := from + at
		from = use + len(assigned[1])
		if from < len(scope) && isPHPIdentifierPart(scope[from]) {
			continue
		}
		// Once another operation reads or reassigns this name we cannot
		// attribute a later call to the original chain.
		next := skipPHPWhitespace(scope, from)
		return next < len(scope) && scope[next] == '(' ||
			callsFunction(runsValueRe, scope[max(end, use-256):use])
	}
	return false
}

// phpScopeEnd returns how far a variable that code starts with keeps its
// meaning: to the end of the function, or to the next one, where the name can
// stand for something else.
func phpScopeEnd(code string) int {
	if next := phpClosureRe.FindStringIndex(code); next != nil {
		code = code[:next[0]]
	}
	depth := 0
	for i := range len(code) {
		switch code[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth < 0 {
				return i
			}
		}
	}
	return len(code)
}

func chrChainStatementLineRange(lines []string, offsets []int, span []int) (int, int) {
	startLine := lineIndexForOffset(offsets, span[0])
	endLine := lineIndexForOffset(offsets, span[1]-1)

	for startLine > 0 && chrChainPrefixContinues(lines[startLine-1]) {
		startLine--
	}
	for endLine+1 < len(lines) && !strings.Contains(lines[endLine], ";") && chrChainSuffixContinues(lines[endLine+1]) {
		endLine++
		if strings.Contains(lines[endLine], ";") {
			break
		}
	}
	return startLine, endLine
}

func chrChainPrefixContinues(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || trimmed == "<?php" {
		return false
	}
	return strings.HasSuffix(trimmed, "=") ||
		strings.HasSuffix(trimmed, ".") ||
		strings.HasSuffix(trimmed, "(") ||
		strings.HasSuffix(trimmed, ",") ||
		strings.HasSuffix(trimmed, "[")
}

func chrChainSuffixContinues(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return true
	}
	return strings.HasPrefix(trimmed, ".") ||
		strings.HasPrefix(trimmed, ")") ||
		strings.HasPrefix(trimmed, ",") ||
		strings.HasPrefix(trimmed, ";")
}

// lineIndexForOffset returns the index of the line containing the byte
// at offset within the original content.
func lineIndexForOffset(offsets []int, byteOffset int) int {
	if len(offsets) == 0 || byteOffset < 0 {
		return 0
	}
	idx := sort.Search(len(offsets), func(i int) bool {
		return offsets[i] > byteOffset
	}) - 1
	if idx < 0 {
		return 0
	}
	if idx >= len(offsets) {
		return len(offsets) - 1
	}
	return idx
}

// --- Strategy 7: Hex-encoded variable injections ---
// Catches: $GLOBALS["\x61\x64\x6d\x69\x6e"] = eval(...)
// Catches: ${"\x47\x4c\x4f\x42\x41\x4c\x53"}[...] = ...
func removeHexVarInjections(content string) (string, []string) {
	var removals []string
	lines := strings.Split(content, "\n")
	drop := map[int]bool{}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) < 30 {
			continue
		}

		if cleanRegexpHexVar.MatchString(trimmed) {
			lower := strings.ToLower(trimmed)
			// Only remove if combined with dangerous operations
			if strings.Contains(lower, "eval") || strings.Contains(lower, "system(") ||
				strings.Contains(lower, "exec(") || strings.Contains(lower, "base64_decode") ||
				strings.Contains(lower, "assert(") || strings.Contains(lower, "$_post") ||
				strings.Contains(lower, "$_request") || strings.Contains(lower, "$_get") {
				removals = append(removals, fmt.Sprintf("removed hex-encoded variable injection (line %d, %d chars)", i+1, len(trimmed)))
				drop[i] = true
			}
		}
	}

	return withoutPHPLines(content, lines, drop), removals
}
