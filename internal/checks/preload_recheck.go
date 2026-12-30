package checks

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// Every program loads the libraries on the preload list, the package tools
// and CSM's worker included, so a new library can answer for itself. A worker
// takes the new entries off the list, and a second worker, which no longer
// loads them, asks again and puts back what is not proven foreign.

const (
	// preloadCheckFile is on disk from before the entries go off the list
	// until the second worker is done.
	preloadCheckFile = "ld.so.preload.check.json"

	// Programs that start meanwhile run without the library, so a package
	// system that hangs must not keep the entries off for long.
	preloadAskTimeout = time.Minute

	// preloadAnswersKey remembers the outcome for each entry, so that no scan
	// takes the same entry off again.
	preloadAnswersKey = "_ld_preload_answers"

	// An entry that nobody could vouch for is asked about again after this.
	preloadDoubtTTL = 24 * time.Hour

	// Real lists do not come near this. A sparse library of any size, or many
	// names for one, is free to make and would take hours to read.
	preloadDigestLimit = 256 << 20

	preloadUnverified = "CSM cannot verify a new entry in "
)

// preloadMaps lists the files this process has mapped. Go reads it by system
// call, past any library that replaces the C library's functions.
var preloadMaps = "/proc/self/maps"

// preloadProgram is the program file of this process.
var preloadProgram = "/proc/self/exe"

// preloadCheck is the open question about entries that are off the list.
type preloadCheck struct {
	Saved     string   `json:"saved"` // the list as it was, in the undo directory
	Entries   []string `json:"entries"`
	Claimed   []string `json:"claimed,omitempty"` // diagnostic only, never grounds for removal
	Reserve   string   `json:"reserve,omitempty"`
	Held      string   `json:"held,omitempty"`
	Final     string   `json:"final,omitempty"` // content installed by a partial restore
	Lock      int      `json:"lock,omitempty"`
	FindingID string   `json:"finding_id,omitempty"`
}

func (result *PreloadResult) nameLists() []*[]string {
	return []*[]string{&result.Removed, &result.Owned, &result.Disowned, &result.Off}
}

func (result *PreloadResult) encodeNames() {
	for _, names := range result.nameLists() {
		*names = encodedPreloadNames(*names)
	}
}

func (result *PreloadResult) decodeNames() bool {
	for _, names := range result.nameLists() {
		if *names != nil && !decodePreloadNames(*names) {
			return false
		}
	}
	return true
}

// holdEntries records the check and plans to take every new entry off. All of
// them go, because one that stays could answer for the others.
func (plan *preloadPlan) holdEntries(saved string, file *os.File, entry os.FileInfo, fresh []string, findingID string) error {
	var lock int
	if entry.Mode().IsRegular() {
		var err error
		lock, err = lockFlags(file)
		if err != nil {
			return err
		}
	}
	reserve, err := reservePreload(file, plan.base)
	if err != nil {
		return err
	}
	plan.check = &preloadCheck{
		Saved: saved, Entries: fresh, Claimed: plan.owned,
		Lock: lock, FindingID: findingID, Reserve: reserve,
	}
	plan.held, plan.names = fresh, nil
	return nil
}

func (check preloadCheck) save() error {
	check.Entries = encodedPreloadNames(check.Entries)
	check.Claimed = encodedPreloadNames(check.Claimed)
	data, err := json.Marshal(check)
	if err != nil {
		return err
	}
	return writeUndoFile(preloadCheckFile, data)
}

// dropUnused closes the check after a failed write that took
// nothing off the list.
func (check preloadCheck) dropUnused() error {
	if !preloadCheckOpen() {
		return check.close()
	}
	file, content, err := openPreload()
	if err != nil {
		// The entries may be off, so the check stays open.
		return err
	}
	_ = file.Close()
	present := preloadEntries(content)
	if slices.ContainsFunc(check.Entries, func(name string) bool { return !slices.Contains(present, name) }) {
		return nil
	}
	// Recovery must confirm the flags first.
	if check.Lock != 0 {
		return nil
	}
	return check.close()
}

func readPreloadCheck() (check preloadCheck, saved []byte, err error) {
	if err = checkPreloadDir(filepath.Dir(hardeningUndoDir), hardeningUndoOwner); err != nil {
		return check, nil, err
	}
	data, err := readUndoFileLimited(preloadCheckFile, 12*preloadSizeLimit+1024)
	if err != nil {
		return check, nil, err
	}
	if err = json.Unmarshal(data, &check); err != nil {
		return check, nil, err
	}
	if len(check.Entries) == 0 || !decodePreloadNames(check.Entries) || check.Claimed != nil && !decodePreloadNames(check.Claimed) ||
		check.Final != "" && !preloadCopyPattern.MatchString(check.Final) ||
		!preloadCopyPattern.MatchString(check.Saved) || !privilegeBitsFindingID.MatchString(check.FindingID) ||
		check.Lock&^0x30 != 0 || check.Reserve != "" && !preloadReservePattern.MatchString(check.Reserve) {
		return check, nil, errors.New("invalid record of the check")
	}
	saved, err = readUndoFileLimited(check.Saved, preloadSizeLimit)
	if err != nil {
		return check, nil, err
	}
	if len(saved) > preloadSizeLimit || preloadCopyName(saved) != check.Saved || len(newPreloadEntries(withLines(check.Entries), preloadEntries(saved))) != 0 {
		return check, nil, errors.New("preload backup does not match the check")
	}
	return check, saved, nil
}

// preloadMapID uses the spelling of the device and inode in /proc/self/maps.
func preloadMapID(info os.FileInfo) string {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	dev := uint64(st.Dev) // #nosec G115 -- a device number, signed on some systems.
	return fmt.Sprintf("%02x:%02x %d", unix.Major(dev), unix.Minor(dev), st.Ino)
}

// systemLibraries returns the code this process loads without any list: the
// program, the loader beside which its libraries live, what they need in turn,
// and what is opened at run time for the journal and for user lookups. What
// cannot be read is left out, so that it counts as loaded by the list.
func systemLibraries() map[string]bool {
	own := map[string]bool{}
	if path, err := filepath.EvalSymlinks(preloadProgram); err == nil {
		own[path] = true
	}
	program, err := elf.Open(preloadProgram)
	if err != nil {
		return own
	}
	defer func() { _ = program.Close() }()
	section := program.Section(".interp")
	if section == nil {
		return own
	}
	interp, err := section.Data()
	if err != nil {
		return own
	}
	loader, err := filepath.EvalSymlinks(strings.TrimRight(string(interp), "\x00"))
	if err != nil {
		return own
	}
	queue, err := program.ImportedLibraries()
	if err != nil {
		return own
	}
	queue = append(queue, filepath.Base(loader))
	// sdjournal tries these names in order. Newer systemd releases open
	// the decompressor only when a compressed journal entry is read.
	for _, name := range []string{"libsystemd-journal.so.0", "libsystemd-journal.so", "libsystemd.so.0", "libsystemd.so"} {
		if info, err := os.Stat(filepath.Join(filepath.Dir(loader), name)); err == nil && info.Mode().IsRegular() {
			queue = append(queue, name, "libzstd.so.1", "liblz4.so.1", "liblzma.so.5")
			break
		}
	}
	switches, _ := os.ReadFile("/etc/nsswitch.conf")
	for line := range strings.Lines(string(switches)) {
		line, _, _ = strings.Cut(line, "#")
		_, services, _ := strings.Cut(line, ":")
		for _, service := range strings.Fields(services) {
			queue = append(queue, "libnss_"+service+".so.2")
		}
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if strings.ContainsAny(name, "/$") {
			continue
		}
		path, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(loader), name))
		if err != nil || own[path] {
			continue
		}
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		if library, err := elf.Open(path); err == nil {
			own[path] = true
			more, _ := library.ImportedLibraries()
			queue = append(queue, more...)
			_ = library.Close()
		}
	}
	return own
}

// Compare hard links by file identity. On overlay and btrfs the device in
// maps can differ from stat's. The same path and inode tie the two together.
// Never use a replacement at a deleted mapping's former path.
func preloadMappedFile(path, inode string) (string, string) {
	identity := func(info os.FileInfo, err error) string {
		if err == nil && info.Mode().IsRegular() {
			id := preloadMapID(info)
			if _, current, _ := strings.Cut(id, " "); current == inode {
				return id
			}
		}
		return ""
	}
	// Linux also prints a literal " (deleted)" in a live filename.
	if id := identity(osFS.Lstat(path)); id != "" {
		return path, id
	}
	name, deleted := strings.CutSuffix(path, " (deleted)")
	if deleted {
		// /proc/self/exe still identifies the running binary after an upgrade.
		if exe, err := os.Readlink(preloadProgram); err == nil && exe == path {
			return name, identity(osFS.Stat(preloadProgram))
		}
	}
	return name, ""
}

func preloadKnownFiles(system map[string]bool, kept []string) map[string]bool {
	ids := map[string]bool{}
	for path := range system {
		if info, err := osFS.Stat(path); err == nil {
			ids[preloadMapID(info)] = true
		}
	}
	if info, err := osFS.Stat(preloadProgram); err == nil {
		ids[preloadMapID(info)] = true
	}
	for _, name := range kept {
		if lib, why := judgePreload(name); why == "" {
			ids[preloadMapID(lib.file)] = true
		}
	}
	delete(ids, "")
	return ids
}

// The loader expands tokens before following links. Try the glibc spellings
// for the supported architectures. These are candidates for a match only,
// never evidence for trusting a mapping or for removing a library.
func preloadTokenReplacers() []*strings.Replacer {
	program, err := filepath.EvalSymlinks(preloadProgram)
	if err != nil {
		program, _ = os.Readlink(preloadProgram)
	}
	origin := filepath.Dir(program)
	platforms := []string{"x86_64", "haswell", "xeon_phi"}
	if runtime.GOARCH == "arm64" {
		platforms = []string{"aarch64"}
	}
	libraries := []string{"lib", "lib64", "lib/" + platforms[0] + "-linux-gnu"}
	var expand []*strings.Replacer
	for _, platform := range platforms {
		for _, lib := range libraries {
			expand = append(expand, strings.NewReplacer(
				"$ORIGIN", origin, "${ORIGIN}", origin,
				"$PLATFORM", platform, "${PLATFORM}", platform,
				"$LIB", lib, "${LIB}", lib,
			))
		}
	}
	return expand
}

func preloadLoaderNames(name string, expand []*strings.Replacer) []string {
	if !strings.Contains(name, "$") {
		return []string{name}
	}
	var names []string
	for _, tokens := range expand {
		// Repeated $ORIGIN tokens can expand far past a Linux pathname.
		path := limitedOutput{limit: unix.PathMax - 1}
		if _, err := tokens.WriteString(&path, name); err == nil {
			if candidate := path.buf.String(); !slices.Contains(names, candidate) {
				names = append(names, candidate)
			}
		}
	}
	return names
}

type preloadMappings struct {
	files, bases, dirs map[string]bool
}

func (m preloadMappings) matchesPath(path string) bool {
	if m.files[path] {
		return true
	}
	info, err := osFS.Stat(path)
	if err == nil && m.files[preloadMapID(info)] {
		return true
	}
	// Even when the last file is gone, its name can still be recovered
	// from the surviving directory and library links.
	lib, _ := tracePreloadLibrary(path, info)
	return slices.ContainsFunc(lib.names, func(key string) bool { return m.files[key] })
}

func (m preloadMappings) matches(name, candidate string) bool {
	if candidate != name && m.bases[filepath.Base(candidate)] {
		return true
	}
	if !strings.Contains(candidate, "/") {
		if m.bases[candidate] {
			return true
		}
		// A bare soname often links to a versioned file beside it.
		for dir := range m.dirs {
			if m.matchesPath(filepath.Join(dir, candidate)) {
				return true
			}
		}
		return false
	}
	if !filepath.IsAbs(candidate) {
		// A slash makes this a path relative to the working directory.
		// Preserve ".." until the links before it have been followed.
		if cwd, err := os.Getwd(); err == nil {
			candidate = cwd + "/" + candidate
		}
	}
	return m.matchesPath(candidate)
}

// preloadLoaded reports why this process cannot get an honest answer about
// names: it has one of their libraries loaded, and only the list explains that.
// The kept entries stay on the list and explain themselves. An entry that
// cannot be inspected is a reason only if loaded code has its name, or it would
// protect the ones beside it.
func preloadLoaded(names, kept []string) error {
	data, err := os.ReadFile(preloadMaps)
	if err != nil {
		return fmt.Errorf("CSM cannot list the libraries it has loaded: %w", err)
	}
	incomplete := errors.New("CSM cannot verify its loaded libraries from incomplete process mappings")
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return incomplete
	}
	system := systemLibraries()
	own := preloadKnownFiles(system, kept)
	mapped := preloadMappings{files: map[string]bool{}, bases: map[string]bool{}, dirs: map[string]bool{}}
	found := false
	for line := range strings.Lines(string(data)) {
		// Address, permissions, offset, device, inode, then the path.
		fields := strings.Fields(line)
		if len(fields) < 5 || len(fields[1]) != 4 {
			return incomplete
		}
		slash := strings.Index(line, "/")
		if slash < 0 || fields[1][2] != 'x' {
			continue
		}
		found = true
		id := fields[3] + " " + fields[4]
		path := strings.TrimSuffix(line[slash:], "\n")
		if own[id] || system[path] {
			continue
		}
		name, file := preloadMappedFile(path, fields[4])
		// Whatever was at a system library's path is loaded without the list,
		// also the file that a package update has replaced since, under any name.
		if own[file] || system[name] {
			continue
		}
		if file != "" {
			mapped.files[file] = true
		}
		mapped.files[id], mapped.files[name] = true, true
		mapped.bases[filepath.Base(name)] = true
		mapped.dirs[filepath.Dir(name)] = true
	}
	if !found {
		return incomplete
	}
	if len(mapped.files) == 0 {
		return nil
	}
	expand := preloadTokenReplacers()
	for _, name := range names {
		for _, candidate := range preloadLoaderNames(name, expand) {
			if mapped.matches(name, candidate) {
				return fmt.Errorf("CSM was started with %s loaded, which can change every answer CSM gets", name)
			}
		}
	}
	return nil
}

// FinishEntries closes the check an earlier worker left open. It asks
// for the owners again and puts back every entry not proven foreign. A refusal
// says why the entries may no longer be removed. They then go back unasked. If
// somebody deleted the list, only what a package owns goes into a new one.
func (req PreloadRequest) FinishEntries(ctx context.Context, info platform.Info, refusal error) PreloadResult {
	lock, err := lockPreloadUndo(false)
	if errors.Is(err, fs.ErrNotExist) {
		return PreloadResult{Status: preloadUnchanged}
	}
	if err != nil {
		return PreloadResult{Status: string(actionlog.Failed), Error: err.Error()}
	}
	defer lock.Close()
	check, saved, err := readPreloadCheck()
	if errors.Is(err, fs.ErrNotExist) && check.Saved == "" {
		return PreloadResult{Status: preloadUnchanged}
	}
	if err == nil && req.Snapshot != "" && req.Snapshot != check.Saved {
		return PreloadResult{Status: string(actionlog.Failed), Error: "the open preload check changed"}
	}
	rec := actionlog.Record{Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile, FindingID: check.FindingID, Result: actionlog.Failed}
	var result PreloadResult
	if err == nil {
		rec.RecoveryPath = filepath.Join(hardeningUndoDir, check.Saved)
		rec.Undo = preloadUndo(rec.RecoveryPath)
		doubt := refusal
		if req.RestoreOnly {
			doubt = errors.New("an entry came back on the list during the check or the list could not be verified")
		} else if !req.RulesID.matches(req.RulesDir) {
			doubt = errors.Join(errPreloadRulesUnreadable, errWorkerRulesMismatch)
		}
		// The list can change under the worker. What it learned is then void,
		// but the entries still have to go back.
		for range 3 {
			result = PreloadResult{Undo: rec.Undo}
			if err = check.finish(ctx, info, saved, doubt, req.RulesDir, &rec, &result); err == nil {
				break
			}
			if errors.Is(err, errPreloadListGone) {
				break
			}
			doubt = err
		}
	}
	if err == nil {
		rec.Result = actionlog.Applied
	} else {
		result = PreloadResult{Undo: rec.Undo, Error: err.Error()}
		rec.Error = err.Error()
	}
	result.Status = string(rec.Result)
	actionlog.Write(rec)
	if err != nil {
		return result
	}
	if !result.Unwritten {
		result.recordWrite()
	}
	if err = check.close(); err != nil {
		result.Error = "closing the check: " + err.Error()
	}
	return result
}

var errPreloadListGone = errors.New("the list was deleted during the check, and nobody can say what belongs on it")

func (check *preloadCheck) finish(ctx context.Context, info platform.Info, saved []byte, doubt error, rulesDir string, rec *actionlog.Record, result *PreloadResult) error {
	entry, err := os.Lstat(preloadFile)
	var file *os.File
	var content []byte
	switch {
	case err == nil:
		if file, content, err = openPreload(); err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		rec.Before = actionlog.FromInfo(entry)
	case !errors.Is(err, os.ErrNotExist):
		return err
	default:
		// There is no list to leave as it is, so whatever goes on it needs proof.
		doubt = nil
	}
	// A crash or failed directory sync after the exchange must not put
	// independently rejected entries back alongside the restored ones.
	if file != nil && check.Final == preloadCopyName(content) {
		result.Unwritten = true
		rec.After = rec.Before
		rec.Reason = "the final list was already installed"
		if check.Lock != 0 {
			return relockPreload(check.Lock, entry, content, result)
		}
		return nil
	}
	held := withoutPreloadEntries(saved, check.Entries)
	if back := newPreloadEntries(content, preloadEntries(held)); len(back) > 0 {
		doubt = cmp.Or(doubt, fmt.Errorf("%s came back on the list during the check", strings.Join(back, ", ")))
	}
	if doubt == nil {
		doubt = preloadLoaded(check.Entries, preloadEntries(content))
	}

	var plan preloadPlan
	if doubt == nil {
		askCtx, cancel := context.WithTimeout(ctx, preloadAskTimeout)
		plan, doubt = foreignLibraries(askCtx, info, check.Entries)
		cancel()
		// The tools loaded whatever was on the list while they ran.
		now, statErr := os.Lstat(preloadFile)
		if file == nil && !errors.Is(statErr, os.ErrNotExist) ||
			file != nil && (statErr != nil || fileResponseIdentity(now) != fileResponseIdentity(entry) || !preloadMatches(preloadFile, entry, file, content)) {
			return errors.New("the list changed during the check")
		}
	}
	// A new refusal must put the held entries back even if both workers
	// agree. A deleted list still needs independent proof of ownership.
	if file != nil && doubt == nil && rulesDir != "" {
		doubt = CheckPreloadRules(rulesDir)
		plan.rulesDir = rulesDir
	}
	plan.base = saved
	switch {
	case file == nil && doubt != nil:
		return fmt.Errorf("%w: %w", errPreloadListGone, doubt)
	case file == nil:
		plan.base = withLines(plan.owned)
	case doubt != nil:
		plan = preloadPlan{base: saved}
	}
	if !bytes.Equal(content, held) {
		// Keep what somebody else wrote and add only what CSM took off.
		present := preloadEntries(content)
		missing := slices.DeleteFunc(newPreloadEntries(plan.base, present), func(name string) bool {
			return !slices.Contains(check.Entries, name)
		})
		plan.base = slices.Clone(content)
		if len(missing) > 0 {
			if len(content) > 0 && content[len(content)-1] != '\n' {
				plan.base = append(plan.base, '\n')
			}
			plan.base = append(plan.base, strings.Join(missing, "\n")+"\n"...)
		}
	}
	text := plan.text()
	if len(text) > preloadSizeLimit {
		return errors.New("merged preload list too large")
	}
	if bytes.Equal(text, content) && !blankPreload(text) || file == nil && blankPreload(text) {
		result.Unwritten = true
		rec.After = rec.Before
	} else {
		if bytes.Equal(saved, text) {
			plan.reserve = check.Reserve
		} else if !blankPreload(text) && len(plan.names) != 0 {
			plan.check = check
		}
		// Cancellation ends the query, never the rollback.
		after, replaceErr := plan.replace(context.WithoutCancel(ctx), entry, file, content, result)
		if replaceErr != nil {
			return replaceErr
		}
		entry = after
		rec.After = &actionlog.FileState{}
		if after != nil {
			rec.After = actionlog.FromInfo(after)
		}
	}

	text = plan.text()
	if file == nil {
		result.Off = newPreloadEntries(withLines(check.Entries), slices.Concat(plan.names, plan.owned))
	}
	if doubt == nil {
		result.Removed, result.Owned = plan.names, plan.owned
		result.Disowned = slices.DeleteFunc(slices.Clone(plan.names), func(name string) bool { return !slices.Contains(check.Claimed, name) })
		result.Doubt = strings.Join(plan.left, "; ")
		rec.Reason = plan.reason()
		if len(result.Disowned) > 0 {
			rec.Reason += "; the first answer was false for " + strings.Join(result.Disowned, ", ")
		}
		if len(result.Off) > 0 {
			rec.Reason += "; the list was deleted during the check, so these stay off as well: " + strings.Join(result.Off, ", ")
		}
	} else {
		result.Doubt = doubt.Error()
		result.Suppressed = errors.Is(doubt, errPreloadSuppressed)
		result.RulesUnreadable = errors.Is(doubt, errPreloadRulesUnreadable)
		rec.Reason = "no trustworthy answer: " + result.Doubt
	}
	if check.Lock != 0 {
		if entry == nil || !bytes.Equal(content, held) && !bytes.Equal(text, saved) {
			result.Unlocked = true
		} else if err := relockPreload(check.Lock, entry, text, result); err != nil {
			return fmt.Errorf("restoring preload flags: %w", err)
		}
	}
	return nil
}

func withLines(names []string) []byte { return []byte(strings.Join(names, "\n")) }

func relockPreload(lock int, entry os.FileInfo, text []byte, result *PreloadResult) error {
	file, err := openSiteSettings(preloadFile, unix.O_NOFOLLOW)
	if err != nil {
		return err
	}
	defer file.Close()
	if !preloadMatches(preloadFile, entry, file, text) || fileLinkCount(entry) != 1 {
		return errors.New("preload file changed before relock")
	}
	flags, err := lockFlags(file)
	if err != nil {
		return err
	}
	if flags&lock != lock {
		if err := relockFile(file, lock); err != nil {
			return err
		}
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if result.Written != nil {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		result.Written.Identity, _ = selfWriteIdentityFromFileInfo(info)
	}
	return nil
}

func preloadCheckOpen() bool {
	_, err := os.Lstat(filepath.Join(hardeningUndoDir, preloadCheckFile))
	return !errors.Is(err, os.ErrNotExist)
}

// preloadStillListed returns the names that are on the list now. The daemon
// looks for itself, because a hostile library can answer for the worker. A list
// it cannot read may hold them all.
func preloadStillListed(names []string) []string {
	file, content, err := openPreload()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return names
	}
	_ = file.Close()
	present := preloadEntries(content)
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !slices.Contains(present, name) })
}

type preloadAnswer struct {
	Pending string    `json:"pending,omitempty"` // identity during an interrupted second query
	Library string    `json:"library"`           // empty if nobody could read it, which is never an owner's
	Owned   bool      `json:"owned,omitempty"`
	At      time.Time `json:"at"`
}

// preloadDigests names the content behind each entry. Unlike an inode it
// survives a reboot and a copy. It is empty when the content cannot be read or
// does not fit the limit for all names. Callers pass the entries in the order
// of the list, so that the same ones fit every time.
func preloadDigests(names []string) []string {
	digests := make([]string, len(names))
	left := int64(preloadDigestLimit)
	for i, name := range names {
		digests[i] = preloadLibraryDigest(name, &left)
	}
	return digests
}

func preloadLibraryDigest(name string, left *int64) string {
	file, err := openSiteSettings(name, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || info.Size() > *left {
		return ""
	}
	*left -= info.Size()
	h := sha256.New()
	if _, err := io.CopyN(h, file, info.Size()); err != nil {
		return ""
	}
	if after, err := file.Stat(); err != nil || fileResponseIdentity(info) != fileResponseIdentity(after) {
		return ""
	}
	return fmt.Sprintf("%d:%x", info.Size(), h.Sum(nil))
}

func preloadAnswers(st *state.Store) map[string]preloadAnswer {
	answers := map[string]preloadAnswer{}
	if raw, ok := st.GetRaw(preloadAnswersKey); ok {
		if json.Unmarshal([]byte(raw), &answers) != nil || answers == nil {
			return map[string]preloadAnswer{}
		}
	}
	return answers
}

// settledPreload returns the names whose outcome still counts, and those among
// them that belong to a package.
func settledPreload(st *state.Store, names []string) (settled, owned []string) {
	answers := preloadAnswers(st)
	digests := preloadDigests(names)
	for i, encoded := range encodedPreloadNames(names) {
		answer, ok := answers[encoded]
		if !ok {
			continue
		}
		if answer.Pending != "" {
			info, err := os.Stat(names[i])
			if err == nil && time.Since(answer.At) < preloadDoubtTTL && fileResponseIdentity(info) == answer.Pending {
				settled = append(settled, names[i])
			}
			continue
		}
		digest := digests[i]
		// Two failures to read say nothing about the content. They only
		// keep a library nobody can read from going off the list all day.
		if answer.Library != digest || (!answer.Owned || digest == "") && time.Since(answer.At) >= preloadDoubtTTL {
			continue
		}
		settled = append(settled, names[i])
		if answer.Owned && digest != "" {
			owned = append(owned, names[i])
		}
	}
	return settled, owned
}

func rememberPreload(st *state.Store, fresh, confirmed, doubtful []string, verified map[string]string) error {
	answers := preloadAnswers(st)
	current := encodedPreloadNames(fresh)
	for name := range answers {
		if !slices.Contains(current, name) {
			delete(answers, name)
		}
	}
	digests := preloadDigests(fresh)
	for i, name := range fresh {
		owned := slices.Contains(confirmed, name)
		if !owned && !slices.Contains(doubtful, name) {
			continue
		}
		if verified != nil {
			info, err := os.Stat(name)
			if err != nil || verified[name] == "" || verified[name] != fileResponseIdentity(info) {
				delete(answers, current[i])
				continue
			}
		}
		answers[current[i]] = preloadAnswer{Library: digests[i], Owned: owned && digests[i] != "", At: time.Now()}
	}
	return savePreloadAnswers(st, answers)
}

func savePreloadAnswers(st *state.Store, answers map[string]preloadAnswer) error {
	raw, _ := json.Marshal(answers)
	return st.SetRawAndSave(preloadAnswersKey, string(raw))
}

var preloadCopyPattern = regexp.MustCompile(`^ld\.so\.preload\.[0-9a-f]{64}$`)
var preloadReservePattern = regexp.MustCompile(`^\.csm-restore-[A-Z2-7]{26,}$`)

// The first worker and systemd-run both load the suspect libraries. Only
// the journal and the daemon's own observations can start the second step.
func runPreloadStep(ctx context.Context, cfg *config.Config, req PreloadRequest, trusted bool) (PreloadResult, error) {
	ctx, cancel := context.WithTimeout(ctx, preloadTimeout)
	defer cancel()
	result, err := runPreloadWorker(ctx, cfg, req)
	if !trusted {
		result = PreloadResult{}
		if err != nil {
			err = errors.New("preload worker failed without a trusted reply")
		}
	}
	if err != nil {
		actionlog.Write(actionlog.Record{Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile, FindingID: req.FindingID, Result: actionlog.Failed, Error: "not confirmed: " + err.Error()})
	}
	return result, err
}

// A missing baseline or an unreadable list is not proof of an empty list.
// Also compare with the saved list: a reload may have accepted an entry
// while the check was open.
func trustedPreloadList(st *state.Store, check preloadCheck, saved []byte) bool {
	known, content, fresh := unknownPreloadEntries(st)
	if known == nil {
		_, err := os.Lstat(preloadFile)
		return errors.Is(err, fs.ErrNotExist)
	}
	held := withoutPreloadEntries(saved, check.Entries)
	if len(newPreloadEntries(content, preloadEntries(held))) != 0 {
		return false
	}
	_, owned := settledPreload(st, fresh)
	return len(owned) == len(fresh)
}

func finishPreloadStep(ctx context.Context, cfg *config.Config, st *state.Store, check preloadCheck, saved []byte, trustState bool) (PreloadResult, error) {
	undo := preloadUndo(filepath.Join(hardeningUndoDir, check.Saved))
	identities := map[string]string{}
	for _, name := range check.Entries {
		if info, err := os.Stat(name); err == nil {
			identities[name] = fileResponseIdentity(info)
		}
	}
	// PID 1 may finish restoring the list after the daemon has died.
	// Persist the retry interval before starting the unit. No unconfirmed
	// answer can grant ownership, and a replacement needs a new check.
	if trustState && len(preloadStillListed(check.Entries)) == 0 {
		answers := preloadAnswers(st)
		for i, encoded := range encodedPreloadNames(check.Entries) {
			if id := identities[check.Entries[i]]; id != "" {
				answers[encoded] = preloadAnswer{Pending: id, At: time.Now()}
			}
		}
		if err := savePreloadAnswers(st, answers); err != nil {
			actionlog.Write(actionlog.Record{Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile, Result: actionlog.Failed, Error: "saving the preload retry time: " + err.Error()})
		}
	}
	trusted := trustState && trustedPreloadList(st, check, saved)
	req := PreloadRequest{Known: []string{}, Finish: true, Snapshot: check.Saved, RestoreOnly: !trusted}
	result, err := runPreloadStep(ctx, ResponseConfig(cfg, st), req, trusted)
	result.Undo = undo
	if !trusted {
		result.Doubt = "an entry came back on the list during the check or the list could not be verified"
	}
	if err == nil && preloadCheckOpen() {
		err = errors.New(cmp.Or(result.Error, "the check is still open"))
	}
	if err != nil {
		return PreloadResult{Undo: undo, verified: identities}, err
	}
	if !trusted {
		if len(preloadStillListed(check.Entries)) != len(check.Entries) && check.Final == "" {
			return result, errors.New("could not confirm restoration of the original entries")
		}
		return result, nil
	}
	if result.Status != string(actionlog.Applied) || result.Error != "" {
		return PreloadResult{Undo: undo}, errors.New(cmp.Or(result.Error, "the worker did not confirm the final list"))
	}
	// Never associate a reply with a library installed after the query.
	result.verified = identities
	if len(preloadStillListed(result.Removed)) == 0 {
		if !result.Unwritten {
			st.DeleteRaw(rootReferencePrefix + preloadFile)
			result.recordWrite()
		} else if len(result.Removed) > 0 {
			held := withoutPreloadEntries(saved, check.Entries)
			if id, ok := check.heldIdentity(held); ok {
				st.DeleteRaw(rootReferencePrefix + preloadFile)
				recordSelfWrite(preloadFile, fmt.Sprintf("%x", sha256.Sum256(held)), &id)
			}
		}
	}
	return result, nil
}

// FinishPreloadCheck closes a check that an earlier run left open, even
// when the operator has disabled new removals.
func FinishPreloadCheck(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
	if st == nil || ctx.Err() != nil || !preloadCheckOpen() {
		return nil
	}
	lock, err := lockPreloadState(st.Directory())
	if err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil
		}
		// A state store failure cannot be allowed to prevent rollback.
		return recoverPreload(ctx, cfg, st, false, nil)
	}
	defer lock.Close()
	return recoverPreload(ctx, cfg, st, true, nil)
}

func recoverPreload(ctx context.Context, cfg *config.Config, st *state.Store, trustState bool, expected *preloadCheck) []alert.Finding {
	check, saved, err := readPreloadCheck()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && check.Saved == "" {
			return nil
		}
		return []alert.Finding{preloadOpenFinding(err, "")}
	}
	if expected != nil && (check.Saved != expected.Saved || !slices.Equal(check.Entries, expected.Entries)) {
		return []alert.Finding{preloadOpenFinding(errors.New("the open check does not match the observed preload list"), "")}
	}
	result, err := finishPreloadStep(ctx, cfg, st, check, saved, trustState)
	if err != nil {
		// If the unit finished before its reply was lost, honor the same
		// retry interval as any other inconclusive answer.
		if trustState && !preloadCheckOpen() && len(preloadStillListed(check.Entries)) == len(check.Entries) {
			_, _, fresh := unknownPreloadEntries(st)
			doubtful := preloadDoubts(check.Entries, nil)
			saveErr := rememberPreload(st, fresh, nil, doubtful, result.verified)
			return []alert.Finding{preloadUncertain(check.Entries, errors.Join(err, saveErr).Error())}
		}
		return []alert.Finding{preloadOpenFinding(err, result.Undo)}
	}
	found := append(preloadRemovedFindings(result), preloadOffFindings(result)...)
	if !trustState {
		return append(found, preloadWarning("CSM cannot verify the preload response state directory"))
	}
	_, _, fresh := unknownPreloadEntries(st)
	doubtful := preloadDoubts(check.Entries, result.Owned)
	live := PreloadRemovalEnabled(cfg) && !cfg.AutoResponseDryRunEnabled()
	if result.Suppressed {
		// Accept only the list the worker saw. Another entry could
		// have appeared since the rule was removed.
		acceptPreloadSnapshot(st, saved)
	}
	if result.RulesUnreadable && live {
		if paused := suppressionsPause(st.Directory(), errPreloadRulesUnreadable); paused != nil {
			found = append(found, *paused)
		}
	}
	if result.Suppressed || result.RulesUnreadable || len(doubtful) > 0 && live && skipPreloadRemoval(st, &found) {
		// A policy refusal is not an inconclusive package answer. Drop
		// the retry reservations made before the confirmation worker ran.
		fresh = slices.DeleteFunc(fresh, func(name string) bool { return slices.Contains(doubtful, name) })
		doubtful = nil
	}
	if err := rememberPreload(st, fresh, result.Owned, doubtful, result.verified); err != nil {
		found = append(found, preloadWarning("CSM could not save the ownership answers: "+err.Error()))
	}
	if len(doubtful) > 0 && live {
		found = append(found, preloadUncertain(doubtful, cmp.Or(result.Doubt, "the entry returned before the check finished")))
	}
	return found
}

func preloadDoubts(names, settled []string) []string {
	return slices.DeleteFunc(preloadStillListed(names), func(name string) bool {
		if slices.Contains(settled, name) {
			return true
		}
		_, why := judgePreload(name)
		return why != ""
	})
}

// A rule saved while a worker ran accepts the entry just like a rule
// present at dispatch. A read failure must leave it eligible for retry.
func skipPreloadRemoval(st *state.Store, notices *[]alert.Finding) bool {
	f := PreloadEntryFinding()
	rules := readResponseRules(st.Directory())
	skip, paused := rules.suppressed(&f, preloadFile)
	if paused != nil {
		*notices = append(*notices, *paused)
	}
	if skip && rules.err == nil {
		AcceptPreloadEntries(st)
	}
	return skip
}

// RespondToPreload serializes the whole transaction, including recovery
// and recording the outcome. A stop after a hold still gets a bounded
// opportunity to restore the file.
func RespondToPreload(ctx context.Context, cfg *config.Config, st *state.Store, f alert.Finding) []alert.Finding {
	if !PreloadRemovalEnabled(cfg) || ctx.Err() != nil || st == nil {
		return nil
	}
	lock, err := lockPreloadState(st.Directory())
	if err != nil {
		return []alert.Finding{preloadWarning(err.Error())}
	}
	defer lock.Close()
	if preloadCheckOpen() {
		return recoverPreload(ctx, cfg, st, true, nil)
	}
	known, content, fresh := unknownPreloadEntries(st)
	if len(fresh) == 0 {
		return nil
	}
	var notices []alert.Finding
	if skipPreloadRemoval(st, &notices) {
		return notices
	}
	req := PreloadRequest{Known: known, FindingID: alert.FindingID(f)}
	if cfg.AutoResponseDryRunEnabled() {
		acceptPreloadSnapshot(st, content)
		dryCtx, cancel := context.WithTimeout(ctx, preloadTimeout)
		defer cancel()
		RemoveNewPreloadEntries(dryCtx, platform.Detect(), req, true)
		return nil
	}
	settled, owned := settledPreload(st, fresh)
	if len(settled) == len(fresh) || len(settled) > 0 && len(preloadDoubts(fresh, settled)) == 0 {
		return nil
	}
	pending := newPreloadEntries(content, slices.Concat(known, owned))
	// A baseline name may have left the list since it was recorded.
	kept := newPreloadEntries(content, pending)
	if loaded := preloadLoaded(pending, kept); loaded != nil {
		actionlog.Write(actionlog.Record{Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile, FindingID: req.FindingID, Result: actionlog.Refused, Error: loaded.Error()})
		doubtful := preloadDoubts(fresh, settled)
		if len(doubtful) == 0 {
			return nil
		}
		err = rememberPreload(st, fresh, nil, doubtful, nil)
		return []alert.Finding{preloadUncertain(doubtful, errors.Join(loaded, err).Error())}
	}
	req.Hold, req.Settled, req.Snapshot = true, owned, preloadCopyName(content)
	_, err = runPreloadStep(ctx, ResponseConfig(cfg, st), req, false)
	if preloadCheckOpen() {
		return recoverPreload(context.WithoutCancel(ctx), cfg, st, true, &preloadCheck{Saved: req.Snapshot, Entries: pending})
	}
	// The first worker's reply is untrusted. Check for a policy change
	// here before reporting a failed package lookup.
	if skipPreloadRemoval(st, &notices) {
		return notices
	}
	doubtful := preloadDoubts(fresh, settled)
	if len(doubtful) == 0 {
		return nil
	}
	why := "the worker did not leave a check for independent confirmation"
	if err != nil {
		why = err.Error()
	}
	return []alert.Finding{preloadUncertain(doubtful, why)}
}

func preloadWarning(detail string) alert.Finding {
	f := PreloadEntryFinding()
	f.Message = preloadUnverified + preloadFile
	f.Details = detail
	return f
}

func preloadUncertain(doubtful []string, why string) alert.Finding {
	return preloadWarning(fmt.Sprintf("CSM left the entry in place: %s\nNo trustworthy answer says whether a package owns the library: %s.\nA hostile library on this list can change what programs on this server report, so check it from another system.", truncate(strings.Join(doubtful, ", "), 500), truncate(why, 500)))
}

// preloadRemovedFindings reports the removed entries that are gone now.
func preloadRemovedFindings(result PreloadResult) []alert.Finding {
	listed := preloadStillListed(result.Removed)
	gone := slices.DeleteFunc(slices.Clone(result.Removed), func(name string) bool { return slices.Contains(listed, name) })
	if result.Status != string(actionlog.Applied) || len(gone) == 0 {
		return nil
	}
	observeAutoResponse("preload", 1)
	details := "No package owns the library. It stays in place for inspection, and running processes keep it until they restart.\n"
	if len(result.Disowned) > 0 {
		details += fmt.Sprintf("The first answer of the package system was false. It named an owner while this library was loaded: %s\n",
			truncate(strings.Join(result.Disowned, ", "), 500))
	}
	if result.Unlocked {
		details += "The file was locked against changes, and CSM removed the lock.\n"
	}
	return []alert.Finding{{
		Severity:  alert.Warning,
		Check:     "auto_response",
		Message:   fmt.Sprintf("AUTO-FIX: removed from %s: %s", preloadFile, truncate(strings.Join(gone, ", "), 500)),
		Details:   details + "To undo: " + result.Undo,
		Timestamp: time.Now(),
	}}
}

func preloadOpenFinding(err error, undo string) alert.Finding {
	f := PreloadEntryFinding()
	f.Message = preloadUnverified + preloadFile + ", and the entry is off the list"
	f.Details = fmt.Sprintf("CSM took the new entries off the list to ask again who owns them, and could not finish: %s.\nIt tries again every ten minutes. ", truncate(err.Error(), 500))
	if undo == "" {
		f.Details += "The action log has the command that restores the list."
	} else {
		f.Details += "To restore the list: " + undo
	}
	return f
}

// preloadOffFindings reports the entries that went with a deleted list.
func preloadOffFindings(result PreloadResult) []alert.Finding {
	if len(result.Off) == 0 {
		return nil
	}
	f := PreloadEntryFinding()
	f.Message = preloadUnverified + preloadFile + ", and the entry is off the list"
	f.Details = fmt.Sprintf("Somebody deleted the list while CSM asked who owns its new entries. CSM put back only what a package owns, and nothing proves that for: %s\nTo restore the list: %s",
		truncate(strings.Join(result.Off, ", "), 500), result.Undo)
	return []alert.Finding{f}
}
