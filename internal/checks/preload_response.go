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
	"syscall"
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
	// Only the worker's own configuration can supply the rules directory.
	RulesDir  string        `json:"-"`
	RulesID   workerRulesID `json:"rules_id,omitempty"`
	Known     []string      `json:"known"`
	FindingID string        `json:"finding_id,omitempty"`
	// Settled entries have a current package confirmation.
	Settled []string `json:"settled,omitempty"`
	// Hold requires a second, independent answer before permanent removal.
	Hold bool `json:"hold,omitempty"`
	// Snapshot binds the hold to the list the daemon checked.
	Snapshot string `json:"snapshot,omitempty"`
	// Finish asks again about the entries an earlier worker took off.
	Finish bool `json:"finish,omitempty"`
	// RestoreOnly carries the daemon's refusal into the finishing unit.
	RestoreOnly bool `json:"restore_only,omitempty"`
}

var (
	errPreloadRulesUnreadable = errors.New("cannot read suppression rules for preload changes")
	errPreloadSuppressed      = errors.New("preload change is suppressed")
)

// CheckPreloadRules checks the worker's own state directory again after
// package queries or staging a replacement. Either can take several seconds.
func CheckPreloadRules(dir string) error {
	if err := CheckPreloadState(dir, os.Geteuid()); err != nil {
		return fmt.Errorf("%w: %w", errPreloadRulesUnreadable, err)
	}
	suppressed, err := state.SuppressedAt(dir, PreloadEntryFinding())
	if err != nil {
		return fmt.Errorf("%w: %w", errPreloadRulesUnreadable, err)
	}
	if suppressed {
		return errPreloadSuppressed
	}
	return nil
}

// PreloadResult is what the worker did. Status is an action log result, or
// "unchanged" when the file has no new entry.
type PreloadResult struct {
	verified map[string]string       // daemon observations before starting the second worker
	Status   string                  `json:"status"`
	Written  *durableSelfWriteRecord `json:"written,omitempty"`
	Removed  []string                `json:"removed,omitempty"`
	Unlocked bool                    `json:"unlocked,omitempty"`
	Undo     string                  `json:"undo,omitempty"`
	Error    string                  `json:"error,omitempty"`

	// A worker that asked again sets these.
	Unwritten bool     `json:"unwritten,omitempty"` // the file was already as it should be
	Owned     []string `json:"owned,omitempty"`     // put back, a package owns them
	Disowned  []string `json:"disowned,omitempty"`  // removed, against the first answer
	Off       []string `json:"off,omitempty"`       // not put back, without proof that no package owns them
	Doubt     string   `json:"doubt,omitempty"`     // why other entries stay

	// The daemon can see different rules by the time the reply arrives.
	Suppressed      bool `json:"suppressed,omitempty"`
	RulesUnreadable bool `json:"rules_unreadable,omitempty"`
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

// blankPreload reports a list with nothing but separators.
func blankPreload(content []byte) bool { return len(bytes.Trim(content, " \t\n:")) == 0 }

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

// RemoveNewPreloadEntries records a preview or applies a removal plan.
// Live worker requests require a hold even for a negative first answer.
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
	if !dryRun {
		if !req.RulesID.matches(req.RulesDir) {
			return result, errWorkerRulesMismatch
		}
		lock, err := lockPreloadUndo(true)
		if err != nil {
			return result, err
		}
		defer lock.Close()
		if preloadCheckOpen() {
			return result, errors.New("an earlier check is still open")
		}
	}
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
	if req.Snapshot != "" && req.Snapshot != preloadCopyName(content) {
		return result, errors.New("the preload list changed before the worker started")
	}
	fresh := newPreloadEntries(content, slices.Concat(req.Known, req.Settled))
	if len(fresh) == 0 {
		result.Status = preloadUnchanged
		return result, nil
	}
	askCtx, cancel := context.WithTimeout(ctx, preloadAskTimeout)
	plan, err := foreignLibraries(askCtx, info, fresh)
	cancel()
	hold := req.Hold && !dryRun && ctx.Err() == nil && preloadPackages(info) != nil && len(plan.libraries) > 0
	if err != nil && !hold {
		return result, err
	}
	if len(plan.names) == 0 && !hold {
		return result, errors.New(strings.Join(plan.left, "; "))
	}
	plan.base = content
	defer func() { rec.Reason = plan.reason() }()
	if dryRun {
		rec.Result = actionlog.DryRun
		return result, nil
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if req.RulesDir != "" {
		if err = CheckPreloadRules(req.RulesDir); err != nil {
			return result, err
		}
		plan.rulesDir = req.RulesDir
	}
	// Named after its content, so a file that keeps coming back leaves one copy.
	saved := preloadCopyName(content)
	if err = writeUndoFile(saved, content); err != nil {
		return result, fmt.Errorf("saving a copy: %w", err)
	}
	rec.Result = actionlog.Failed
	rec.RecoveryPath = filepath.Join(hardeningUndoDir, saved)
	rec.Undo = preloadUndo(rec.RecoveryPath)
	if hold {
		if err = plan.holdEntries(saved, file, entry, fresh, req.FindingID); err != nil {
			return result, fmt.Errorf("recording the check: %w", err)
		}
	}
	after, err := plan.replace(ctx, entry, file, content, &result)
	if err != nil {
		if hold {
			err = errors.Join(err, plan.check.dropUnused())
		}
		return result, err
	}
	if after != nil {
		rec.After = actionlog.FromInfo(after)
	} else {
		rec.After = &actionlog.FileState{}
	}
	rec.Result = actionlog.Applied
	result.Removed, result.Undo = slices.Concat(plan.names, plan.held), rec.Undo
	return result, nil
}

func preloadCopyName(content []byte) string {
	return fmt.Sprintf("ld.so.preload.%x", sha256.Sum256(content))
}

func preloadUndo(saved string) string {
	return "install -m 0644 " + shellQuote(saved) + " " + shellQuote(preloadFile)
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
	info, err := osFS.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return preloadLibrary{}, false
	}
	return tracePreloadLibrary(name, info)
}

// A dangling link still names a deleted mapping. Only a chain verified
// against a live file can be used to ask about package ownership.
func tracePreloadLibrary(name string, info os.FileInfo) (preloadLibrary, bool) {
	lib := preloadLibrary{file: info}
	// Linux follows at most 40 links before reaching the file.
	for range 41 {
		dir, base := filepath.Split(name)
		if strings.ContainsAny(name, "\r\n") {
			return lib, false
		}
		parent, aliases, ok := preloadParents(dir)
		if !ok {
			return lib, false
		}
		path := filepath.Join(parent, base)
		for _, alias := range aliases {
			if alias == parent {
				continue
			}
			same, err := samePreloadName(alias, parent, base)
			if err != nil {
				return lib, false
			}
			if same {
				lib.names = append(lib.names, filepath.Join(alias, base))
			}
		}
		lib.names = append(lib.names, path)
		fi, err := osFS.Lstat(path)
		if err != nil {
			return lib, false
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return lib, info != nil && os.SameFile(info, fi)
		}
		name, err = osFS.Readlink(path)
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

// A package may list a library under any directory in a chain of links.
// Keep each spelling for comparison, but walk the unshortened components
// so that ".." takes effect only after the preceding link.
func preloadParents(dir string) (string, []string, bool) {
	parent := "/"
	var aliases []string
	for links := 0; dir != ""; {
		part, rest, _ := strings.Cut(dir, "/")
		dir = rest
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			parent = filepath.Dir(parent)
			continue
		}
		path := filepath.Join(parent, part)
		fi, err := osFS.Lstat(path)
		if err != nil {
			return "", nil, false
		}
		if fi.IsDir() {
			parent = path
			continue
		}
		if fi.Mode()&os.ModeSymlink == 0 || links == 40 {
			return "", nil, false
		}
		links++
		target, err := osFS.Readlink(path)
		if err != nil || strings.ContainsAny(target, "\r\n") {
			return "", nil, false
		}
		if alias := filepath.Join(path, rest); !slices.Contains(aliases, alias) {
			aliases = append(aliases, alias)
		}
		if filepath.IsAbs(target) {
			parent = "/"
		}
		dir = target + "/" + rest
	}
	return parent, aliases, true
}

// A hard-linked relative symlink can lead to different libraries in two
// directories. Conversely, bind mounts can give one directory different
// contents under its two names.
func samePreloadName(a, b, base string) (bool, error) {
	if same, err := samePreloadPath(a, b); err != nil || !same {
		return false, err
	}
	return samePreloadPath(filepath.Join(a, base), filepath.Join(b, base))
}

func samePreloadPath(a, b string) (bool, error) {
	infoA, errA := osFS.Stat(a)
	infoB, errB := osFS.Stat(b)
	for _, err := range []error{errA, errB} {
		// A shortened path can run into a non-directory or a loop. The
		// loader could not open that either, so it does not name this
		// library. Any other failure leaves ownership unknown.
		if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) &&
			!errors.Is(err, syscall.ELOOP) && !errors.Is(err, syscall.ENAMETOOLONG) {
			return false, err
		}
	}
	return errA == nil && errB == nil && os.SameFile(infoA, infoB), nil
}

func (plan preloadPlan) unchanged(name string) bool {
	lib := plan.libraries[name]
	now, ok := inspectPreloadLibrary(name)
	if !ok || !slices.Equal(lib.names, now.names) || fileResponseIdentity(lib.file) != fileResponseIdentity(now.file) {
		return false
	}
	for _, path := range lib.names {
		if queried, ok := plan.spellings[path]; ok && !slices.Equal(queried, mergedUsrSpellings(path)) {
			return false
		}
	}
	return true
}

type preloadPlan struct {
	rulesDir  string   // only removals need permission, never a rollback
	base      []byte   // the list to take the entries from
	left      []string // entries that stay, each with the reason
	names     []string // entries no package owns
	owned     []string
	held      []string // entries to take off until the second answer
	reserve   string   // prepared rollback for an exact restoration
	check     *preloadCheck
	libraries map[string]preloadLibrary
	spellings map[string][]string
	undecided map[string]bool // paths whose names could not be looked up
}

// text returns the list without the entries that go.
func (plan preloadPlan) text() []byte {
	return withoutPreloadEntries(plan.base, slices.Concat(plan.names, plan.held))
}

func (plan preloadPlan) reason() string {
	if len(plan.held) > 0 {
		return "asking for the owner again while the new entries are off the list: " + strings.Join(plan.held, ", ")
	}
	if len(plan.names) == 0 {
		return strings.Join(plan.left, "; ")
	}
	reason := "no package owns " + strings.Join(plan.names, ", ")
	if len(plan.left) > 0 {
		reason += "; left in place: " + strings.Join(plan.left, "; ")
	}
	return reason
}

// judgePreload finds the library of a name, or says why it cannot be judged.
func judgePreload(name string) (preloadLibrary, string) {
	// The loader looks a bare name up in its own directories and expands
	// variables such as $LIB, so neither says which file it loads.
	if !filepath.IsAbs(name) || strings.Contains(name, "$") {
		return preloadLibrary{}, name + " is not an absolute path"
	}
	lib, ok := inspectPreloadLibrary(name)
	if !ok {
		return preloadLibrary{}, name + " does not resolve to a regular file"
	}
	return lib, ""
}

// foreignLibraries returns the names that lead to a file no package owns, and
// why each other name is left alone. An error leaves the libraries it found.
func foreignLibraries(ctx context.Context, info platform.Info, names []string) (plan preloadPlan, err error) {
	plan.libraries = map[string]preloadLibrary{}
	var ask []string
	for _, name := range names {
		if err = ctx.Err(); err != nil {
			return preloadPlan{}, err
		}
		lib, why := judgePreload(name)
		if why != "" {
			plan.left = append(plan.left, why)
			continue
		}
		plan.libraries[name] = lib
		ask = append(ask, lib.names...)
	}
	if len(ask) == 0 {
		return plan, nil
	}
	unowned, err := plan.unpackagedFiles(ctx, info, ask)
	if err != nil {
		return preloadPlan{libraries: plan.libraries}, err
	}
	free := make(map[string]bool, len(unowned))
	for _, path := range unowned {
		free[path] = true
	}
	for _, name := range names {
		lib, ok := plan.libraries[name]
		switch {
		case !ok:
		case slices.ContainsFunc(lib.names, func(path string) bool { return plan.undecided[path] }):
			plan.left = append(plan.left, name+" cannot be checked for an owner")
		case !plan.unchanged(name):
			plan.left = append(plan.left, name+" changed during the package query")
		case slices.ContainsFunc(lib.names, func(path string) bool { return !free[path] }):
			plan.left = append(plan.left, name+" belongs to a package")
			plan.owned = append(plan.owned, name)
		default:
			plan.names = append(plan.names, name)
		}
	}
	return plan, nil
}

type ownershipQuery func(context.Context, []string) ([]string, error)

// preloadPackages returns the ownership query of the host's package system, or
// nil when CSM does not know it.
func preloadPackages(info platform.Info) ownershipQuery {
	switch info.PackageFormat() {
	case platform.FormatDeb:
		return unpackagedDebian
	case platform.FormatRPM:
		return unpackagedRPM
	}
	return nil
}

// unpackagedFiles returns the paths the package system says no package owns.
// A path it does not answer for is left out.
func (plan *preloadPlan) unpackagedFiles(ctx context.Context, info platform.Info, paths []string) ([]string, error) {
	ask := preloadPackages(info)
	if ask == nil {
		return nil, errors.New("the package system is not supported")
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	plan.spellings = make(map[string][]string, len(paths))
	plan.undecided = map[string]bool{}
	free, err := plan.queryPreloadNames(ctx, paths, ask)
	if err != nil {
		return nil, err
	}
	var unowned []string
	for _, path := range paths {
		spellings := plan.spellings[path]
		if len(spellings) == 0 || !slices.Equal(spellings, mergedUsrSpellings(path)) {
			plan.undecided[path] = true
			continue
		}
		allFree := true
		for _, name := range spellings {
			unpackaged, answered := free[name]
			if !answered {
				plan.undecided[path] = true
			}
			allFree = allFree && unpackaged
		}
		if allFree {
			unowned = append(unowned, path)
		}
	}
	if len(paths) > 0 && len(plan.undecided) == len(paths) {
		return nil, errors.New("cannot verify the names of the library")
	}
	return unowned, nil
}

// Only complete replies count. Split a failed batch to isolate bad arguments
// without attributing diagnostics to paths by their text. Missing map keys
// have no reliable answer, even if a failed command printed a result.
func (plan preloadPlan) queryPreloadNames(ctx context.Context, paths []string, ask ownershipQuery) (map[string]bool, error) {
	free := make(map[string]bool, len(paths))
	var firstErr error
	var query func([]string) error
	query = func(batch []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		found, err := ask(ctx, batch)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			for _, name := range batch {
				free[name] = false
			}
			for _, name := range found {
				free[name] = true
			}
			return nil
		}
		if firstErr == nil {
			firstErr = err
			// A broken package database would otherwise cost two
			// failed queries per name. Check the control on its own.
			if len(paths) > 1 || len(batch) > 1 {
				if _, controlErr := ask(ctx, nil); controlErr != nil {
					return controlErr
				}
			}
		}
		if len(batch) == 1 {
			return nil
		}
		mid := len(batch) / 2
		if err := query(batch[:mid]); err != nil {
			return err
		}
		return query(batch[mid:])
	}
	// Snapshot each alias set once. A retry must not forget a name
	// that disappeared during an earlier query.
	seen := map[string]bool{}
	for batch := range slices.Chunk(paths, 64) {
		var names []string
		for _, path := range batch {
			plan.spellings[path] = mergedUsrSpellings(path)
			for _, name := range plan.spellings[path] {
				if !seen[name] {
					names = append(names, name)
					seen[name] = true
				}
			}
		}
		if len(names) == 0 {
			continue
		}
		if err := query(names); err != nil {
			return nil, err
		}
	}
	if len(free) == 0 {
		return nil, firstErr
	}
	return free, nil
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
	// One argument can have several owners. Each run of bare names
	// must cover the arguments between two explicit misses. The first
	// run also has to cover the control.
	misses := make(map[string]int, len(paths))
	for i, path := range paths {
		misses["file "+path+" is not owned by any package"] = i
	}
	var unowned []string
	next, owners := -1, 0
	covered := func(end int) bool {
		return end == next && owners == 0 || end > next && owners >= end-next
	}
	for _, line := range lines {
		if !strings.ContainsAny(line, " \t:/") {
			owners++
			continue
		}
		i, ok := misses[line]
		if !ok || !covered(i) {
			return nil, errPackageRecords
		}
		unowned = append(unowned, paths[i])
		next, owners = i+1, 0
	}
	if !covered(len(paths)) {
		return nil, errPackageRecords
	}
	return unowned, nil
}

var dpkgPattern = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`)

func unpackagedDebian(ctx context.Context, paths []string) ([]string, error) {
	args := []string{"-S", packageQueryControl}
	for _, path := range paths {
		args = append(args, dpkgPattern.Replace(path))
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
	return slices.DeleteFunc(slices.Clone(paths), func(path string) bool { return listed[path] }), nil
}

// Packages on a merged-usr host may list either of the two names. Elsewhere
// they are two files, and the owner of one says nothing about the other.
func mergedUsrSpellings(path string) []string {
	short := strings.TrimPrefix(strings.TrimPrefix(path, "/usr/"), "/")
	dir, _, _ := strings.Cut(short, "/")
	switch dir {
	case "bin", "sbin", "lib", "lib32", "lib64", "libx32":
		parent, base := filepath.Split(short)
		same, err := samePreloadName("/"+parent, "/usr/"+parent, base)
		if err != nil {
			return nil
		}
		if same {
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
	if err == nil && file != nil {
		err = preserveLoaderAccess(file, staged)
	}
	if err == nil {
		// Last, because it also limits an access list copied above.
		mode := os.FileMode(0644)
		if file != nil {
			var info os.FileInfo
			info, err = file.Stat()
			if err == nil {
				mode &= info.Mode().Perm()
			}
		}
		if err == nil {
			// #nosec G302 -- retain existing loader access, capped at root-writable 0644.
			err = staged.Chmod(mode)
		}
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
// A held list stays as a file, which carries its access policy to the next.
// Without a file, the replacement takes the name only while it is free.
func (plan *preloadPlan) replace(ctx context.Context, entry os.FileInfo, file *os.File, content []byte, result *PreloadResult) (after os.FileInfo, err error) {
	parent := filepath.Dir(preloadFile)
	dir, err := safepath.OpenDirNoFollow(parent)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	name, displaced := filepath.Base(preloadFile), ".csm-preload-"+rand.Text()
	var staged *os.File
	var prepared os.FileInfo
	var cleaned []byte
	// A library can change while the backup or replacement is written.
	// Keep it and stage the smaller removal set again, checking every
	// remaining library after each write.
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		cleaned = plan.text()
		if plan.reserve != "" {
			// The saved, digest-checked undo copy remains authoritative.
			// A damaged reservation costs another allocation, not recovery.
			staged, prepared, err = openReservedPreload(dir, plan.reserve, preloadCopyName(cleaned))
			if err != nil {
				plan.reserve = ""
			}
		}
		if staged == nil && (len(plan.held) > 0 || !blankPreload(cleaned)) {
			staged, prepared, err = stagePreload(dir, file, cleaned)
			if err != nil {
				return nil, err
			}
		}
		before := len(plan.names)
		plan.names = slices.DeleteFunc(plan.names, func(name string) bool {
			if plan.unchanged(name) {
				return false
			}
			plan.left = append(plan.left, name+" changed while saving the previous file")
			return true
		})
		if len(plan.names) == before {
			break
		}
		if staged != nil {
			if err = errors.Join(staged.Close(), dir.Remove(staged.Name())); err != nil {
				return nil, err
			}
			staged = nil
		}
		if bytes.Equal(plan.text(), content) {
			return nil, errors.New("a library changed while saving the previous file")
		}
	}
	captured := false
	if staged != nil {
		defer staged.Close()
		displaced = staged.Name()
		defer func() {
			if !captured && displaced != plan.reserve {
				_ = dir.Remove(displaced)
			}
		}()
	}
	installed := func() (os.FileInfo, error) {
		info, statErr := staged.Stat()
		if statErr != nil {
			return nil, statErr
		}
		if identity, ok := selfWriteIdentityFromFileInfo(info); ok {
			result.Written = &durableSelfWriteRecord{Version: durableSelfWriteVersion, Hash: fmt.Sprintf("%x", sha256.Sum256(cleaned)), Identity: identity}
		}
		return info, nil
	}
	if plan.check != nil {
		if len(plan.held) > 0 {
			plan.check.Held = preloadStagedIdentity(prepared)
		} else {
			plan.check.Final = preloadCopyName(cleaned)
		}
		if err = plan.check.save(); err != nil {
			return nil, err
		}
	}
	if file == nil {
		if err = dir.RenameTo(displaced, dir, name); err != nil {
			return nil, err
		}
		captured = true
		if after, err = installed(); err != nil {
			return nil, err
		}
		return after, dir.Sync()
	}
	if !preloadMatches(preloadFile, entry, file, content) {
		return nil, errors.New("the file changed during the check")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	// Saving the check waits on disk. A new suppression must prevent
	// even a temporary removal. Restoring held entries needs no permission.
	if plan.rulesDir != "" {
		if err = CheckPreloadRules(plan.rulesDir); err != nil {
			return nil, err
		}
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
		if after, err = installed(); err != nil {
			return nil, fmt.Errorf("previous file retained at %s: %w", path, err)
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
	// One byte can expand to six bytes in a JSON string, and the request
	// holds two lists of names.
	const requestLimit = 2*6*preloadSizeLimit + 1024
	body, err := io.ReadAll(io.LimitReader(in, requestLimit+1))
	if err != nil {
		return err
	}
	var req PreloadRequest
	if len(body) > requestLimit ||
		jsonv2.Unmarshal(body, &req, jsonv2.RejectUnknownMembers(true)) != nil ||
		req.Snapshot != "" && !preloadCopyPattern.MatchString(req.Snapshot) ||
		!decodePreloadNames(req.Known) || req.Settled != nil && !decodePreloadNames(req.Settled) || !privilegeBitsFindingID.MatchString(req.FindingID) {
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
	result.encodeNames()
	return json.NewEncoder(out).Encode(result)
}

// PreloadRemovalEnabled is the policy shared by the daemon and the worker,
// which may load a newer configuration.
func PreloadRemovalEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.AutoResponse.Enabled && cfg.AutoResponse.QuarantineFiles && !cfg.ObserveMode()
}

// IsPreloadChange reports a finding about a change of the preload file. What
// CSM says about its own check is none, or it would start the next check.
func IsPreloadChange(f alert.Finding) bool {
	return f.Check == "sensitive_file_modified" && f.FilePath == preloadFile && !strings.HasPrefix(f.Message, preloadUnverified)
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
	return launchPreloadWorker(ctx, binary, cfg, exec.LookPath, func(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
		// #nosec G204 -- runRootUnit selects systemd-run or this executable with fixed worker arguments.
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Stdin = bytes.NewReader(input)
		return boundedOutput(cmd)
	}, req)
}

func launchPreloadWorker(ctx context.Context, binary string, cfg *config.Config, lookPath systemdrun.LookPathFunc, run systemdrun.InputRunnerFunc, req PreloadRequest) (PreloadResult, error) {
	var result PreloadResult
	req.RulesID = rulesID(suppressionDir(cfg))
	req.Known, req.Settled = encodedPreloadNames(req.Known), encodedPreloadNames(req.Settled)
	body, err := json.Marshal(req)
	if err != nil {
		return result, err
	}
	out, err := runRootUnit(ctx, binary, cfg, lookPath, run, PreloadWorkerCommand, "csm-preload-", preloadTimeout, body)
	if err != nil {
		return result, err
	}
	if err := jsonv2.Unmarshal(out, &result, jsonv2.RejectUnknownMembers(true)); err != nil || !result.decodeNames() {
		return PreloadResult{}, errors.New("invalid preload worker reply")
	}
	return result, nil
}

// PreloadRemovalDue reports whether the file has a new entry that can be
// removed now, or one whose owner nobody confirmed. The response to a finding
// can have left it: the library was not there yet, or the package system did
// not answer. If unreadable rules prevent a retry, return the pause notice
// here because the original finding need not fire again.
func PreloadRemovalDue(ctx context.Context, cfg *config.Config, st *state.Store) (bool, *alert.Finding) {
	return preloadRemovalDue(ctx, platform.Detect(), cfg, st)
}

func preloadRemovalDue(ctx context.Context, info platform.Info, cfg *config.Config, st *state.Store) (bool, *alert.Finding) {
	if st == nil || ctx.Err() != nil || preloadCheckOpen() || checkPreloadBaseline(st.Directory(), hardeningUndoOwner) != nil {
		return false, nil
	}
	_, content, fresh := unknownPreloadEntries(st)
	if len(fresh) == 0 {
		return false, nil
	}
	live := PreloadRemovalEnabled(cfg) && !cfg.AutoResponseDryRunEnabled()
	var rules []state.SuppressionRule
	err := checkPreloadStateFile(st.Directory(), "suppressions.json", hardeningUndoOwner)
	if err == nil {
		rules, err = st.LoadSuppressionsChecked()
	}
	if err != nil {
		if live {
			return false, suppressionsPause(st.Directory(), err)
		}
		return false, nil
	}
	if !live || st.IsSuppressed(PreloadEntryFinding(), rules) {
		acceptPreloadSnapshot(st, content)
		return false, nil
	}
	if preloadPackages(info) == nil {
		return false, nil
	}
	// No package reply obtained with the entry loaded can make it due.
	settled, _ := settledPreload(st, fresh)
	for _, name := range fresh {
		if !slices.Contains(settled, name) {
			if _, why := judgePreload(name); why == "" {
				return ctx.Err() == nil, nil
			}
		}
	}
	return false, nil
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
