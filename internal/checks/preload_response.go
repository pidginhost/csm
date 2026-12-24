package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	Status   string   `json:"status"`
	Removed  []string `json:"removed,omitempty"`
	Unlocked bool     `json:"unlocked,omitempty"`
	Undo     string   `json:"undo,omitempty"`
	Error    string   `json:"error,omitempty"`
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
	// #nosec G304 -- fixed path. A link is followed, as the loader does.
	file, err := os.OpenFile(preloadFile, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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
	raw, _ := json.Marshal(preloadEntries(content))
	st.SetRaw(preloadEntriesKey, string(raw))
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
	foreign, left, err := foreignLibraries(ctx, info, fresh)
	if err != nil {
		return result, err
	}
	if len(foreign) == 0 {
		return result, errors.New(strings.Join(left, "; "))
	}
	rec.Reason = "no package owns " + strings.Join(foreign, ", ")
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
	if entry.Mode().IsRegular() {
		if result.Unlocked, err = unlockFile(file); err != nil {
			return result, fmt.Errorf("clearing the immutable flag: %w", err)
		}
	}
	if err = replacePreload(entry, file, content, withoutPreloadEntries(content, foreign)); err != nil {
		return result, err
	}
	if after, statErr := os.Stat(preloadFile); statErr == nil {
		rec.After = actionlog.FromInfo(after)
	} else {
		rec.After = &actionlog.FileState{}
	}
	rec.RecoveryPath = filepath.Join(hardeningUndoDir, saved)
	rec.Undo = "install -m 0644 " + shellQuote(rec.RecoveryPath) + " " + shellQuote(preloadFile)
	rec.Result = actionlog.Applied
	result.Removed, result.Undo = foreign, rec.Undo
	return result, nil
}

// foreignLibraries returns the names that lead to a file no package owns, and
// why each other name is left alone.
func foreignLibraries(ctx context.Context, info platform.Info, names []string) (foreign, left []string, err error) {
	paths := map[string][]string{}
	var ask []string
	for _, name := range names {
		// The loader looks a bare name up in its own directories and expands
		// variables such as $LIB, so neither says which file it loads.
		if !filepath.IsAbs(name) || strings.Contains(name, "$") {
			left = append(left, name+" is not an absolute path")
			continue
		}
		resolved, pathErr := filepath.EvalSymlinks(name)
		if pathErr != nil {
			left = append(left, name+" cannot be resolved")
			continue
		}
		if file, statErr := os.Stat(resolved); statErr != nil || !file.Mode().IsRegular() {
			left = append(left, name+" is not a regular file")
			continue
		}
		paths[name] = []string{filepath.Clean(name), resolved}
		ask = append(ask, paths[name]...)
	}
	if len(ask) == 0 {
		return nil, left, nil
	}
	unowned, err := unpackagedFiles(ctx, info, ask)
	if err != nil {
		return nil, nil, err
	}
	for _, name := range names {
		switch {
		case paths[name] == nil:
		case !slices.ContainsFunc(paths[name], func(path string) bool { return !slices.Contains(unowned, path) }):
			foreign = append(foreign, name)
		default:
			left = append(left, name+" belongs to a package")
		}
	}
	return foreign, left, nil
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

// ownershipLines runs an ownership query. Both tools exit with a status when
// a file has no owner, so only a missing answer about the control file tells
// that the query failed.
func ownershipLines(ctx context.Context, tool string, args ...string) ([]string, error) {
	out, err := runPackageQuery(ctx, tool, args...)
	if err != nil && packageExitCode(err) <= 0 {
		return nil, queryError(tool, err)
	}
	return packageOutputLines(out)
}

var errPackageRecords = errors.New("the package system does not know the system's own files")

func unpackagedRPM(ctx context.Context, paths []string) ([]string, error) {
	args := append([]string{"-qf", "--qf", `%{NAME}\n`, packageQueryControl}, paths...)
	lines, err := ownershipLines(ctx, "rpm", args...)
	if err != nil {
		return nil, err
	}
	// Answers come in the order of the arguments, a bare name for an owner.
	if len(lines) == 0 || strings.ContainsAny(lines[0], " :/") {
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
	lines, err := ownershipLines(ctx, "dpkg-query", args...)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	for _, line := range lines {
		// Root can divert any path, so a diversion says nothing of an owner.
		if strings.HasPrefix(line, "local diversion ") || strings.HasPrefix(line, "diversion by ") {
			continue
		}
		// "package, package: /path"
		if i := strings.Index(line, ": /"); i >= 0 {
			listed[line[i+2:]] = true
		}
	}
	if !listed[packageQueryControl] {
		return nil, errPackageRecords
	}
	return slices.DeleteFunc(slices.Clone(paths), func(path string) bool {
		return slices.ContainsFunc(mergedUsrSpellings(path), func(s string) bool { return listed[s] })
	}), nil
}

// mergedUsrSpellings returns path with and without /usr. Where /lib is a link
// to /usr/lib, a release's packages list files under one of the two.
func mergedUsrSpellings(path string) []string {
	if short, ok := strings.CutPrefix(path, "/usr/lib"); ok {
		return []string{path, "/lib" + short}
	}
	if strings.HasPrefix(path, "/lib") {
		return []string{path, "/usr" + path}
	}
	return []string{path}
}

// replacePreload swaps in the cleaned content and removes the file when nothing
// is left of it. It puts everything back if what it displaced is not what was
// read. entry is the directory entry and file what it leads to.
func replacePreload(entry os.FileInfo, file *os.File, content, cleaned []byte) error {
	parent := filepath.Dir(preloadFile)
	dir, err := safepath.OpenDirNoFollow(parent)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	staged, err := dir.CreateTemp()
	if err != nil {
		return err
	}
	name, stagedName := filepath.Base(preloadFile), staged.Name()
	keep := false
	defer func() {
		if !keep {
			_ = dir.Remove(stagedName)
		}
	}()
	_, err = staged.Write(cleaned)
	if err == nil {
		err = preserveLoaderAccess(file, staged)
	}
	if err == nil {
		// Last, because it also limits an access list copied above.
		err = staged.Chmod(0o644)
	}
	if err == nil {
		err = staged.Sync()
	}
	if err = errors.Join(err, staged.Close()); err != nil {
		return err
	}
	if err = dir.ExchangeTo(stagedName, dir, name); err != nil {
		return err
	}
	displaced, err := os.Lstat(filepath.Join(parent, stagedName))
	same := err == nil && os.SameFile(entry, displaced)
	if same {
		now, readErr := readPreload(file)
		same = readErr == nil && bytes.Equal(now, content)
	}
	if !same {
		if err = dir.ExchangeTo(stagedName, dir, name); err != nil {
			keep = true
			return fmt.Errorf("the file changed during the check; its last version is %s: %w", filepath.Join(parent, stagedName), err)
		}
		return errors.New("the file changed during the check")
	}
	if len(bytes.TrimSpace(cleaned)) == 0 {
		if err = dir.Remove(name); err != nil {
			return err
		}
	}
	return dir.Sync()
}

// HandlePreload reads one request from in, runs remove on it, and writes the
// result to out as JSON.
func HandlePreload(in io.Reader, out io.Writer, remove func(PreloadRequest) (PreloadResult, error)) error {
	body, err := io.ReadAll(io.LimitReader(in, 2*preloadSizeLimit+1))
	if err != nil {
		return err
	}
	var req PreloadRequest
	if len(body) > 2*preloadSizeLimit ||
		jsonv2.Unmarshal(body, &req, jsonv2.RejectUnknownMembers(true)) != nil ||
		!privilegeBitsFindingID.MatchString(req.FindingID) {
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
	if !PreloadRemovalEnabled(cfg) || cfg.AutoResponseDryRunEnabled() {
		return false
	}
	_, _, fresh := unknownPreloadEntries(st)
	if len(fresh) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, preloadTimeout)
	defer cancel()
	foreign, _, err := foreignLibraries(ctx, info, fresh)
	return err == nil && len(foreign) > 0
}

// unknownPreloadEntries returns the recorded entries, the present content and
// the entries that were added since. Without a record nothing is new.
func unknownPreloadEntries(st *state.Store) (known []string, content []byte, fresh []string) {
	if st == nil {
		return nil, nil, nil
	}
	raw, ok := st.GetRaw(preloadEntriesKey)
	if !ok || json.Unmarshal([]byte(raw), &known) != nil {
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
		RemoveNewPreloadEntries(ctx, platform.Detect(), req, true)
		return nil
	}
	// The watchers can see the write before the worker's answer arrives.
	expected := withoutPreloadEntries(content, fresh)
	RecordSelfWrite(preloadFile, expected)
	result, err := runPreloadWorker(ctx, cfg, req)
	if err != nil {
		forgetSelfWrites(preloadFile)
		actionlog.Write(actionlog.Record{
			Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile, FindingID: req.FindingID,
			Result: actionlog.Failed, Error: "not confirmed: " + err.Error(),
		})
		return nil
	}
	if result.Status != string(actionlog.Applied) || len(result.Removed) == 0 {
		forgetSelfWrites(preloadFile)
		return nil
	}
	// Without a reference the next look reports whatever CSM did not write
	// itself, also when the same entry is back.
	st.DeleteRaw(rootReferencePrefix + preloadFile)
	left := withoutPreloadEntries(content, result.Removed)
	if file, now, err := openPreload(); err == nil {
		_ = file.Close()
		if bytes.Equal(now, left) {
			RecordSelfWrite(preloadFile, now)
		}
	}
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
