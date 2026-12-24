package checks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/systemdrun"
)

// PreloadWorkerCommand is the csm subcommand that takes new entries out of
// /etc/ld.so.preload. The daemon cannot write /etc, so PID 1 starts it as a
// transient unit outside the sandbox. The daemon hands it only the entries it
// knows; the worker reads the file and asks the package system itself.
const PreloadWorkerCommand = "preload-worker"

const (
	preloadOp        = "respond.remove_preload_entry"
	preloadTimeout   = 5 * time.Minute
	preloadSizeLimit = 1 << 20
	preloadUnchanged = "unchanged"

	// preloadEntriesKey holds the entries that are not new.
	preloadEntriesKey = "_ld_preload_entries"

	// packageQueryControl belongs to the C library's package on every
	// supported release. A package system that does not list it has lost its
	// records, and would call every file unowned.
	packageQueryControl = "/etc/ld.so.conf"
)

// preloadFile is the list of libraries the dynamic loader puts in every
// process. Tests point it elsewhere.
var preloadFile = "/etc/ld.so.preload"

// PreloadRequest names the entries that stay.
type PreloadRequest struct {
	Known     []string `json:"known"`
	FindingID string   `json:"finding_id,omitempty"`
}

// PreloadResult is what the worker did. Status is an action log result, or
// "unchanged" when the file has no new entry.
type PreloadResult struct {
	Status   string                  `json:"status"`
	Written  *durableSelfWriteRecord `json:"written,omitempty"`
	Removed  []string                `json:"removed,omitempty"`
	Unlocked bool                    `json:"unlocked,omitempty"`
	Undo     string                  `json:"undo,omitempty"`
	Error    string                  `json:"error,omitempty"`
}

// preloadSpans returns where each name in content starts and ends. Like the
// loader it separates names by white space and colons and drops comments. It
// also ends a name at a NUL, which ends the string the loader opens.
func preloadSpans(content []byte) [][2]int {
	var spans [][2]int
	start, comment := -1, false
	for i := 0; i <= len(content); i++ {
		c := byte('\n')
		if i < len(content) {
			c = content[i]
		}
		if comment {
			comment = c != '\n'
			continue
		}
		if !strings.ContainsRune("#: \t\n\x00", rune(c)) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			spans = append(spans, [2]int{start, i})
			start = -1
		}
		comment = c == '#'
	}
	return spans
}

// preloadEntries returns the names in content, each once.
func preloadEntries(content []byte) []string {
	names := []string{}
	seen := map[string]bool{}
	for _, span := range preloadSpans(content) {
		if name := string(content[span[0]:span[1]]); !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

func newPreloadEntries(content []byte, known []string) []string {
	old := map[string]bool{}
	for _, name := range known {
		old[name] = true
	}
	return slices.DeleteFunc(preloadEntries(content), func(name string) bool { return old[name] })
}

// withoutPreloadEntries drops the given names and the lines they leave empty.
func withoutPreloadEntries(content []byte, names []string) []byte {
	drop := map[string]bool{}
	for _, name := range names {
		drop[name] = true
	}
	var out []byte
	for line := range bytes.Lines(content) {
		var kept []byte
		pos := 0
		for _, span := range preloadSpans(line) {
			if drop[string(line[span[0]:span[1]])] {
				kept = append(kept, bytes.TrimRight(line[pos:span[0]], " \t:")...)
			} else {
				kept = append(kept, line[pos:span[1]]...)
			}
			pos = span[1]
		}
		kept = append(kept, line[pos:]...)
		if len(kept) == len(line) || len(bytes.Trim(kept, " \t\n:\x00")) > 0 {
			out = append(out, kept...)
		}
	}
	return out
}

func openPreload() (*os.File, []byte, error) {
	// Follow links as the loader does, but never open a device, wait for
	// a lease or read a kernel interface via a substituted link.
	file, err := openSiteSettings(preloadFile, 0)
	if err != nil {
		return nil, nil, err
	}
	content, err := readPreload(file)
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, content, nil
}

func readPreload(file *os.File) ([]byte, error) {
	if info, err := file.Stat(); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, errNonRegularFile
	}
	content, err := io.ReadAll(io.NewSectionReader(file, 0, preloadSizeLimit+1))
	if err == nil && len(content) > preloadSizeLimit {
		err = errors.New("the file is too large")
	}
	return content, err
}

// RecordPreloadEntries records the entries present when CSM first looks, so
// that only a later one counts as new.
func RecordPreloadEntries(st *state.Store) {
	if st == nil {
		return
	}
	if _, ok := st.GetRaw(preloadEntriesKey); !ok {
		AcceptPreloadEntries(st)
	}
}

// AcceptPreloadEntries records the present entries as known. It runs when a
// change was reported and the operator's settings leave it alone, so that a
// setting turned on later does not remove an entry that was there before.
func AcceptPreloadEntries(st *state.Store) {
	if st == nil {
		return
	}
	file, content, err := openPreload()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		_ = file.Close()
	}
	acceptPreloadSnapshot(st, content)
}

func acceptPreloadSnapshot(st *state.Store, content []byte) {
	raw, _ := json.Marshal(encodedPreloadNames(preloadEntries(content)))
	st.SetRaw(preloadEntriesKey, string(raw))
}

// JSON replaces invalid UTF-8. Linux filenames are byte strings and
// cannot contain NUL, so use that prefix for a lossless hex spelling.
func encodedPreloadNames(names []string) []string {
	out := slices.Clone(names)
	for i, name := range out {
		if !utf8.ValidString(name) {
			out[i] = "\x00" + hex.EncodeToString([]byte(name))
		}
	}
	return out
}

func decodePreloadNames(names []string) bool {
	if names == nil {
		return false
	}
	for i, name := range names {
		if encoded, ok := strings.CutPrefix(name, "\x00"); ok {
			data, err := hex.DecodeString(encoded)
			if err != nil {
				return false
			}
			names[i] = string(data)
		}
		if names[i] == "" || strings.ContainsAny(names[i], "#: \t\n\x00") {
			return false
		}
	}
	return true
}

// RemoveNewPreloadEntries takes out the entries that are not known and name an
// existing file no package owns. It records the decision and leaves the library
// in place. Any doubt leaves the entry as well.
func RemoveNewPreloadEntries(ctx context.Context, info platform.Info, req PreloadRequest, dryRun bool) PreloadResult {
	rec := actionlog.Record{
		Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile,
		FindingID: req.FindingID, Result: actionlog.Refused,
	}
	result, err := removeNewPreloadEntries(ctx, info, req, dryRun, &rec)
	if err == nil && result.Status == preloadUnchanged {
		return result
	}
	result.Status = string(rec.Result)
	if err != nil {
		result.Error, rec.Error = err.Error(), err.Error()
	}
	actionlog.Write(rec)
	if rec.Result == actionlog.Applied {
		result.recordWrite()
	}
	return result
}

func removeNewPreloadEntries(ctx context.Context, info platform.Info, req PreloadRequest, dryRun bool, rec *actionlog.Record) (PreloadResult, error) {
	var result PreloadResult
	entry, err := os.Lstat(preloadFile)
	if errors.Is(err, os.ErrNotExist) {
		result.Status = preloadUnchanged
		return result, nil
	}
	if err != nil {
		return result, err
	}
	file, content, err := openPreload()
	if err != nil {
		return result, err
	}
	defer func() { _ = file.Close() }()
	if before, statErr := file.Stat(); statErr == nil {
		rec.Before = actionlog.FromInfo(before)
	}
	fresh := newPreloadEntries(content, req.Known)
	if len(fresh) == 0 {
		result.Status = preloadUnchanged
		return result, nil
	}
	plan, left, err := foreignLibraries(ctx, info, fresh)
	if err != nil {
		return result, err
	}
	if len(plan.names) == 0 {
		return result, errors.New(strings.Join(left, "; "))
	}
	rec.Reason = "no package owns " + strings.Join(plan.names, ", ")
	if len(left) > 0 {
		rec.Reason += "; left in place: " + strings.Join(left, "; ")
	}
	if dryRun {
		rec.Result = actionlog.DryRun
		return result, nil
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Named after its content, so a file that keeps coming back leaves one copy.
	saved := fmt.Sprintf("ld.so.preload.%x", sha256.Sum256(content))
	if err = writeUndoFile(saved, content); err != nil {
		return result, fmt.Errorf("saving a copy: %w", err)
	}
	rec.Result = actionlog.Failed
	rec.RecoveryPath = filepath.Join(hardeningUndoDir, saved)
	rec.Undo = "install -m 0644 " + shellQuote(rec.RecoveryPath) + " " + shellQuote(preloadFile)
	after, err := plan.replace(ctx, entry, file, content, &result)
	if err != nil {
		return result, err
	}
	if after != nil {
		rec.After = actionlog.FromInfo(after)
	} else {
		rec.After = &actionlog.FileState{}
	}
	rec.Result = actionlog.Applied
	result.Removed, result.Undo = plan.names, rec.Undo
	return result, nil
}

// The writer and the daemon can run in separate processes. Both use
// the identity from the installed descriptor, never a predicted digest.
func (result PreloadResult) recordWrite() {
	if written := result.Written; written != nil {
		recordSelfWrite(preloadFile, written.Hash, &written.Identity)
	} else {
		forgetSelfWrites(preloadFile)
	}
}

// Keep every library name along a symlink chain. A package can own an
// intermediate link even when it does not own the last file.
type preloadLibrary struct {
	names []string
	file  os.FileInfo
}

func inspectPreloadLibrary(name string) (preloadLibrary, bool) {
	var lib preloadLibrary
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return lib, false
	}
	lib.file = info
	// Linux follows at most 40 links before reaching the file.
	for range 41 {
		dir, base := filepath.Split(name)
		parent, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return lib, false
		}
		path := filepath.Join(parent, base)
		if strings.ContainsAny(name+path, "\r\n") {
			return lib, false
		}
		// A package can list the file under a linked directory. With ".."
		// after a link the shortened name can be in another directory, and
		// then says nothing about this file.
		if clean := filepath.Clean(name); clean != path && sameDirectory(filepath.Dir(clean), parent) {
			lib.names = append(lib.names, clean)
		}
		lib.names = append(lib.names, path)
		fi, err := os.Lstat(path)
		if err != nil {
			return lib, false
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return lib, os.SameFile(info, fi)
		}
		name, err = os.Readlink(path)
		if err != nil {
			return lib, false
		}
		if !filepath.IsAbs(name) {
			// Keep the spelling, and any ".." after a link, as it is.
			name = dir + name
		}
	}
	return lib, false
}

func sameDirectory(a, b string) bool {
	infoA, errA := osFS.Stat(a)
	infoB, errB := osFS.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

func (lib preloadLibrary) unchanged(name string) bool {
	now, ok := inspectPreloadLibrary(name)
	return ok && slices.Equal(lib.names, now.names) && fileResponseIdentity(lib.file) == fileResponseIdentity(now.file)
}

type preloadPlan struct {
	names     []string
	libraries map[string]preloadLibrary
}

// foreignLibraries returns the names that lead to a file no package owns, and
// why each other name is left alone.
func foreignLibraries(ctx context.Context, info platform.Info, names []string) (plan preloadPlan, left []string, err error) {
	plan.libraries = map[string]preloadLibrary{}
	var ask []string
	for _, name := range names {
		if err = ctx.Err(); err != nil {
			return preloadPlan{}, nil, err
		}
		// The loader looks a bare name up in its own directories and expands
		// variables such as $LIB, so neither says which file it loads.
		if !filepath.IsAbs(name) || strings.Contains(name, "$") {
			left = append(left, name+" is not an absolute path")
			continue
		}
		lib, ok := inspectPreloadLibrary(name)
		if !ok {
			left = append(left, name+" does not resolve to a regular file")
			continue
		}
		plan.libraries[name] = lib
		ask = append(ask, lib.names...)
	}
	if len(ask) == 0 {
		return plan, left, nil
	}
	unowned, err := unpackagedFiles(ctx, info, ask)
	if err != nil {
		return preloadPlan{}, nil, err
	}
	free := make(map[string]bool, len(unowned))
	for _, path := range unowned {
		free[path] = true
	}
	for _, name := range names {
		lib, ok := plan.libraries[name]
		switch {
		case !ok:
		case slices.ContainsFunc(lib.names, func(path string) bool { return !free[path] }):
			left = append(left, name+" belongs to a package")
		case !lib.unchanged(name):
			left = append(left, name+" changed during the package query")
		default:
			plan.names = append(plan.names, name)
		}
	}
	return plan, left, nil
}

// unpackagedFiles returns the paths the package system says no package owns.
// A path it does not answer for is left out.
func unpackagedFiles(ctx context.Context, info platform.Info, paths []string) ([]string, error) {
	ask := unpackagedRPM
	switch {
	case info.IsDebianFamily():
		ask = unpackagedDebian
	case !info.IsRHELFamily():
		return nil, errors.New("the package system is not supported")
	}
	slices.Sort(paths)
	var unowned []string
	for batch := range slices.Chunk(slices.Compact(paths), 64) {
		found, err := ask(ctx, batch)
		if err != nil {
			return nil, err
		}
		unowned = append(unowned, found...)
	}
	return unowned, nil
}

// A successful control lookup alone is insufficient. A tool can stop
// midway through a batch after printing that result.
func ownershipLines(ctx context.Context, tool string, args ...string) ([]string, []string, error) {
	var stderr packageOutput
	out, err := packageQueryOutput(ctx, &stderr, tool, args...)
	code := packageExitCode(err)
	if code < 0 || tool == "dpkg-query" && code > 1 {
		return nil, nil, queryError(tool, err)
	}
	lines, err := packageOutputLines(out)
	if err != nil {
		return nil, nil, err
	}
	diagnostics, err := packageOutputLines(stderr.buf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	// The dynamic loader can warn about a different, missing entry before
	// the package tool starts. That warning is not a package query failure.
	diagnostics = slices.DeleteFunc(diagnostics, func(line string) bool {
		return strings.HasPrefix(line, "ERROR: ld.so: object '") && strings.HasSuffix(line, ": ignored.")
	})
	if tool == "dpkg-query" && (code == 1) != (len(diagnostics) > 0) {
		return nil, nil, errPackageRecords
	}
	if tool == "rpm" {
		missing := 0
		for _, line := range lines {
			if strings.HasPrefix(line, "file ") && strings.HasSuffix(line, " is not owned by any package") {
				missing++
			}
		}
		// rpm can report one failure for the batch or one per miss.
		if code != missing && (code != 1 || missing == 0) {
			return nil, nil, errPackageRecords
		}
	}
	return lines, diagnostics, nil
}

var errPackageRecords = errors.New("incomplete package ownership records")

func unpackagedRPM(ctx context.Context, paths []string) ([]string, error) {
	args := append([]string{"-qf", "--qf", `%{NAME}\n`, packageQueryControl}, paths...)
	lines, diagnostics, err := ownershipLines(ctx, "rpm", args...)
	if err != nil {
		return nil, err
	}
	// Answers come in the order of the arguments, a bare name for an owner.
	for _, line := range diagnostics {
		if !rpmBackendWarning(line) {
			return nil, errPackageRecords
		}
	}
	if len(lines) < len(paths)+1 || strings.ContainsAny(lines[0], " :/") {
		return nil, errPackageRecords
	}
	return slices.DeleteFunc(slices.Clone(paths), func(path string) bool {
		return !slices.Contains(lines, "file "+path+" is not owned by any package")
	}), nil
}

var dpkgPattern = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`)

func unpackagedDebian(ctx context.Context, paths []string) ([]string, error) {
	args := []string{"-S", packageQueryControl}
	for _, path := range paths {
		for _, spelling := range mergedUsrSpellings(path) {
			args = append(args, dpkgPattern.Replace(spelling))
		}
	}
	lines, diagnostics, err := ownershipLines(ctx, "dpkg-query", args...)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	answered := map[string]bool{}
	for _, line := range diagnostics {
		pattern, ok := strings.CutPrefix(line, "dpkg-query: no path found matching pattern ")
		if !ok {
			return nil, errPackageRecords
		}
		answered[pattern] = true
	}
	for _, line := range lines {
		// A diversion alone answers the query but does not confer ownership.
		prefix, path, ok := strings.Cut(line, ": /")
		if !ok || prefix == "" {
			return nil, errPackageRecords
		}
		path = "/" + path
		answered[dpkgPattern.Replace(path)] = true
		if !strings.HasPrefix(prefix, "local diversion ") && !strings.HasPrefix(prefix, "diversion by ") {
			listed[path] = true
		}
	}
	if !listed[packageQueryControl] {
		return nil, errPackageRecords
	}
	for _, pattern := range args[2:] {
		if !answered[pattern] {
			return nil, errPackageRecords
		}
	}
	return slices.DeleteFunc(slices.Clone(paths), func(path string) bool {
		return slices.ContainsFunc(mergedUsrSpellings(path), func(s string) bool { return listed[s] })
	}), nil
}

// Packages on a merged-usr host may list either of the two names. Elsewhere
// they are two files, and the owner of one says nothing about the other.
func mergedUsrSpellings(path string) []string {
	short := strings.TrimPrefix(strings.TrimPrefix(path, "/usr/"), "/")
	dir, _, _ := strings.Cut(short, "/")
	switch dir {
	case "bin", "sbin", "lib", "lib32", "lib64", "libx32":
		if sameDirectory("/"+dir, "/usr/"+dir) {
			return []string{"/" + short, "/usr/" + short}
		}
	}
	return []string{path}
}

// A link and the file it points to can change independently. Keep the
// displaced name in the same directory so relative links still resolve.
func preloadMatches(path string, entry os.FileInfo, file *os.File, content []byte) bool {
	now, err := os.Lstat(path)
	if err != nil || !sameCleanFileState(now, entry) {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	target, err := os.Stat(path)
	if err != nil || !os.SameFile(info, target) {
		return false
	}
	data, err := readPreload(file)
	return err == nil && bytes.Equal(data, content)
}

func stagePreload(dir *safepath.Dir, file *os.File, cleaned []byte) (*os.File, os.FileInfo, error) {
	staged, err := dir.CreateTemp()
	if err != nil {
		return nil, nil, err
	}
	_, err = staged.Write(cleaned)
	if err == nil {
		err = preserveLoaderAccess(file, staged)
	}
	if err == nil {
		// Last, because it also limits an access list copied above.
		// #nosec G302 -- the loader reads this file in every user's programs.
		err = staged.Chmod(0o644)
	}
	if err == nil {
		err = staged.Sync()
	}
	info, statErr := staged.Stat()
	if err = errors.Join(err, statErr); err != nil {
		_ = staged.Close()
		_ = dir.Remove(staged.Name())
		return nil, nil, err
	}
	return staged, info, nil
}

// Never unlink the live name. Capture the old entry in one rename when
// removing the last line, or exchange it for the prepared replacement.
func (plan preloadPlan) replace(ctx context.Context, entry os.FileInfo, file *os.File, content []byte, result *PreloadResult) (after os.FileInfo, err error) {
	cleaned := withoutPreloadEntries(content, plan.names)
	parent := filepath.Dir(preloadFile)
	dir, err := safepath.OpenDirNoFollow(parent)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	name, displaced := filepath.Base(preloadFile), ".csm-preload-"+rand.Text()
	var staged *os.File
	var prepared os.FileInfo
	if len(bytes.Trim(cleaned, " \t\n:")) != 0 {
		staged, prepared, err = stagePreload(dir, file, cleaned)
		if err != nil {
			return nil, err
		}
		defer staged.Close()
		displaced = staged.Name()
	}
	captured := false
	defer func() {
		if staged != nil && !captured {
			_ = dir.Remove(displaced)
		}
	}()
	for _, library := range plan.names {
		if !plan.libraries[library].unchanged(library) {
			return nil, errors.New("a library changed while saving the previous file")
		}
	}
	if !preloadMatches(preloadFile, entry, file, content) {
		return nil, errors.New("the file changed during the check")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if entry.Mode().IsRegular() {
		restore, unlockErr := unlockFile(file)
		if unlockErr != nil {
			return nil, fmt.Errorf("clearing the immutable flag: %w", unlockErr)
		}
		if restore != nil {
			result.Unlocked = true
			defer func() {
				if err != nil {
					err = errors.Join(err, restore())
				}
			}()
		}
	}
	if staged == nil {
		err = dir.RenameTo(name, dir, displaced)
	} else {
		err = exchangeLoaderFile(dir, displaced, dir, name)
	}
	if err != nil {
		return nil, err
	}
	captured = true
	path := filepath.Join(parent, displaced)
	if !preloadMatches(path, entry, file, content) {
		return nil, restorePreload(dir, displaced, prepared, staged, cleaned)
	}
	if staged != nil {
		if !preloadMatches(preloadFile, prepared, staged, cleaned) {
			return nil, fmt.Errorf("another writer changed the replacement; previous file retained at %s", path)
		}
		after, err = staged.Stat()
		if err != nil {
			return nil, fmt.Errorf("previous file retained at %s: %w", path, err)
		}
		if identity, ok := selfWriteIdentityFromFileInfo(after); ok {
			result.Written = &durableSelfWriteRecord{Version: durableSelfWriteVersion, Hash: fmt.Sprintf("%x", sha256.Sum256(cleaned)), Identity: identity}
		}
	}
	if err = dir.Remove(displaced); err != nil {
		return nil, fmt.Errorf("previous file retained at %s: %w", path, err)
	}
	return after, dir.Sync()
}

// Rollback can itself race a second writer. Move the live name aside,
// check what we captured, and never overwrite a later arrival.
func restorePreload(dir *safepath.Dir, displaced string, prepared os.FileInfo, staged *os.File, cleaned []byte) error {
	parent, name := filepath.Dir(preloadFile), filepath.Base(preloadFile)
	recovery := filepath.Join(parent, displaced)
	if staged != nil {
		live := ".csm-preload-" + rand.Text()
		if err := dir.RenameTo(name, dir, live); err != nil {
			return fmt.Errorf("changed file retained at %s: %w", recovery, err)
		}
		path := filepath.Join(parent, live)
		if !preloadMatches(path, prepared, staged, cleaned) {
			if err := dir.RenameTo(live, dir, name); err != nil {
				return fmt.Errorf("concurrent edits retained at %s and %s: %w", recovery, path, err)
			}
			return errors.Join(fmt.Errorf("concurrent edit restored; earlier file retained at %s", recovery), dir.Sync())
		}
		if err := dir.Remove(live); err != nil {
			return fmt.Errorf("changed file retained at %s: %w", recovery, err)
		}
	}
	if err := dir.RenameTo(displaced, dir, name); err != nil {
		return fmt.Errorf("changed file retained at %s: %w", recovery, err)
	}
	return errors.Join(errors.New("the file changed during the check"), dir.Sync())
}

// HandlePreload reads one request from in, runs remove on it, and writes the
// result to out as JSON.
func HandlePreload(in io.Reader, out io.Writer, remove func(PreloadRequest) (PreloadResult, error)) error {
	// One byte can expand to six bytes in a JSON string.
	const requestLimit = 6*preloadSizeLimit + 1024
	body, err := io.ReadAll(io.LimitReader(in, requestLimit+1))
	if err != nil {
		return err
	}
	var req PreloadRequest
	if len(body) > requestLimit ||
		jsonv2.Unmarshal(body, &req, jsonv2.RejectUnknownMembers(true)) != nil ||
		!decodePreloadNames(req.Known) || !privilegeBitsFindingID.MatchString(req.FindingID) {
		return errors.New("invalid preload request")
	}
	for _, name := range req.Known {
		if len(name) >= preloadSizeLimit {
			return errors.New("invalid preload request")
		}
	}
	result, err := remove(req)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

// PreloadRemovalEnabled is the policy shared by the daemon and the worker,
// which may load a newer configuration.
func PreloadRemovalEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.AutoResponse.Enabled && cfg.AutoResponse.QuarantineFiles && !cfg.ObserveMode()
}

// IsPreloadChange reports a finding about the preload file.
func IsPreloadChange(f alert.Finding) bool {
	return f.Check == "sensitive_file_modified" && f.FilePath == preloadFile
}

// PreloadEntryFinding stands for an entry that stayed in the file.
func PreloadEntryFinding() alert.Finding {
	return alert.Finding{
		Severity: alert.High, Check: "sensitive_file_modified", FilePath: preloadFile,
		Message: "An entry that no package owns is still in " + preloadFile, Timestamp: time.Now(),
	}
}

// runPreloadWorker lets tests stand in for the root worker.
var runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
	binary, err := os.Executable()
	if err != nil {
		return PreloadResult{}, err
	}
	return launchPreloadWorker(ctx, binary, cfg, exec.LookPath, RunWorkerCommand, req)
}

func launchPreloadWorker(ctx context.Context, binary string, cfg *config.Config, lookPath systemdrun.LookPathFunc, run systemdrun.InputRunnerFunc, req PreloadRequest) (PreloadResult, error) {
	var result PreloadResult
	req.Known = encodedPreloadNames(req.Known)
	body, err := json.Marshal(req)
	if err != nil {
		return result, err
	}
	out, err := runRootUnit(ctx, binary, cfg, lookPath, run, PreloadWorkerCommand, "csm-preload-", preloadTimeout, body)
	if err != nil {
		return result, err
	}
	if err := jsonv2.Unmarshal(out, &result, jsonv2.RejectUnknownMembers(true)); err != nil {
		return PreloadResult{}, errors.New("invalid preload worker reply")
	}
	return result, nil
}

// PreloadRemovalDue reports whether the file has a new entry that can be
// removed now. The response to a finding can have left it: the library was not
// there yet, or the package system did not answer.
func PreloadRemovalDue(ctx context.Context, cfg *config.Config, st *state.Store) bool {
	return preloadRemovalDue(ctx, platform.Detect(), cfg, st)
}

func preloadRemovalDue(ctx context.Context, info platform.Info, cfg *config.Config, st *state.Store) bool {
	if ctx.Err() != nil {
		return false
	}
	_, content, fresh := unknownPreloadEntries(st)
	if len(fresh) == 0 {
		return false
	}
	rules, err := st.LoadSuppressionsChecked()
	if err != nil {
		return false
	}
	if !PreloadRemovalEnabled(cfg) || cfg.AutoResponseDryRunEnabled() || st.IsSuppressed(PreloadEntryFinding(), rules) {
		acceptPreloadSnapshot(st, content)
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, preloadTimeout)
	defer cancel()
	plan, _, err := foreignLibraries(ctx, info, fresh)
	return err == nil && len(plan.names) > 0
}

// unknownPreloadEntries returns the recorded entries, the present content and
// the entries that were added since. Without a record nothing is new.
func unknownPreloadEntries(st *state.Store) (known []string, content []byte, fresh []string) {
	if st == nil {
		return nil, nil, nil
	}
	raw, ok := st.GetRaw(preloadEntriesKey)
	if !ok || jsonv2.Unmarshal([]byte(raw), &known) != nil || !decodePreloadNames(known) {
		return nil, nil, nil
	}
	file, content, err := openPreload()
	if err != nil {
		return nil, nil, nil
	}
	_ = file.Close()
	return known, content, newPreloadEntries(content, known)
}

// RespondToPreload takes new unpackaged entries out of the preload file and
// returns the action finding. The caller leaves out suppressed findings.
func RespondToPreload(ctx context.Context, cfg *config.Config, st *state.Store, f alert.Finding) []alert.Finding {
	if !PreloadRemovalEnabled(cfg) || ctx.Err() != nil {
		return nil
	}
	known, content, fresh := unknownPreloadEntries(st)
	if len(fresh) == 0 {
		return nil
	}
	req := PreloadRequest{Known: known, FindingID: alert.FindingID(f)}
	ctx, cancel := context.WithTimeout(ctx, preloadTimeout)
	defer cancel()
	if cfg.AutoResponseDryRunEnabled() {
		acceptPreloadSnapshot(st, content)
		RemoveNewPreloadEntries(ctx, platform.Detect(), req, true)
		return nil
	}
	result, err := runPreloadWorker(ctx, cfg, req)
	if err != nil {
		actionlog.Write(actionlog.Record{
			Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile, FindingID: req.FindingID,
			Result: actionlog.Failed, Error: "not confirmed: " + err.Error(),
		})
		return nil
	}
	if result.Status != string(actionlog.Applied) || len(result.Removed) == 0 {
		return nil
	}
	// Without a reference the next look reports whatever CSM did not write
	// itself, also when the same entry is back.
	st.DeleteRaw(rootReferencePrefix + preloadFile)
	result.recordWrite()
	observeAutoResponse("preload", 1)
	details := "No package owns the library. It stays in place for inspection, and running processes keep it until they restart.\n"
	if result.Unlocked {
		details += "The file was locked against changes, and CSM removed the lock.\n"
	}
	return []alert.Finding{{
		Severity:  alert.Warning,
		Check:     "auto_response",
		Message:   fmt.Sprintf("AUTO-FIX: removed from %s: %s", preloadFile, truncate(strings.Join(result.Removed, ", "), 500)),
		Details:   details + "To undo: " + result.Undo,
		Timestamp: time.Now(),
	}}
}
