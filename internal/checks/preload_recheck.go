package checks

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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
// and CSM's worker included, so a new library can answer for itself. Only
// "no package owns it" is believed at once. For any other answer a worker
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

	preloadUnverified = "CSM cannot verify a new entry in "
)

// preloadMaps lists the files this process has mapped. Go reads it by system
// call, past any library that replaces the C library's functions.
var preloadMaps = "/proc/self/maps"

// preloadCheck is the open question about entries that are off the list.
type preloadCheck struct {
	Saved     string   `json:"saved"` // the list as it was, in the undo directory
	Entries   []string `json:"entries"`
	Unowned   []string `json:"unowned,omitempty"` // the entries the first answer called foreign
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

// doubted returns the entries that lead to a library and got another answer
// than "no package owns it". The settled ones are left out.
func (plan preloadPlan) doubted(settled []string) []string {
	var names []string
	for name := range plan.libraries {
		if !slices.Contains(plan.names, name) && !slices.Contains(settled, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// holdEntries records the check and plans to take every new entry off. All of
// them go, because one that stays could answer for the others.
func (plan *preloadPlan) holdEntries(saved string, file *os.File, fresh []string, findingID string) error {
	if _, err := readUndoFile(preloadCheckFile); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(errors.New("an earlier check is still open"), err)
	}
	lock, err := lockFlags(file)
	if err != nil {
		return err
	}
	data, err := json.Marshal(preloadCheck{
		Saved: saved, Entries: encodedPreloadNames(fresh), Unowned: encodedPreloadNames(plan.names),
		Lock: lock, FindingID: findingID,
	})
	if err != nil {
		return err
	}
	plan.held, plan.names = fresh, nil
	return writeUndoFile(preloadCheckFile, data)
}

// dropUnusedPreloadCheck closes the check after a failed write that took
// nothing off the list.
func dropUnusedPreloadCheck(entries []string) error {
	file, content, err := openPreload()
	if err != nil {
		// The entries may be off, so the check stays open.
		return err
	}
	_ = file.Close()
	present := preloadEntries(content)
	if slices.ContainsFunc(entries, func(name string) bool { return !slices.Contains(present, name) }) {
		return nil
	}
	return deleteUndoFile(preloadCheckFile)
}

func readPreloadCheck() (check preloadCheck, saved []byte, err error) {
	data, err := readUndoFile(preloadCheckFile)
	if err != nil {
		return check, nil, err
	}
	if err = json.Unmarshal(data, &check); err != nil {
		return check, nil, err
	}
	if !decodePreloadNames(check.Entries) || check.Unowned != nil && !decodePreloadNames(check.Unowned) || check.Saved != filepath.Base(check.Saved) {
		return check, nil, errors.New("invalid record of the check")
	}
	saved, err = readUndoFile(check.Saved)
	return check, saved, err
}

// preloadLoaded reports why this process cannot get an honest answer about
// names: it has one of their libraries loaded.
func preloadLoaded(names []string) error {
	data, err := os.ReadFile(preloadMaps)
	if err != nil {
		return fmt.Errorf("CSM cannot list the libraries it has loaded: %w", err)
	}
	mapped := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		// Address, permissions, offset, device, inode, then the path.
		fields := strings.Fields(line)
		slash := strings.Index(line, "/")
		if len(fields) < 6 || slash < 0 {
			continue
		}
		mapped[fields[3]+" "+fields[4]] = true
		mapped[strings.TrimSuffix(strings.TrimSuffix(line[slash:], "\n"), " (deleted)")] = true
	}
	for _, name := range names {
		lib, _ := inspectPreloadLibrary(name)
		keys := append([]string{name}, lib.names...)
		if lib.file != nil {
			if st, ok := lib.file.Sys().(*syscall.Stat_t); ok {
				dev := uint64(st.Dev) // #nosec G115 -- a device number, signed on some systems.
				keys = append(keys, fmt.Sprintf("%02x:%02x %d", unix.Major(dev), unix.Minor(dev), st.Ino))
			}
		}
		if slices.ContainsFunc(keys, func(key string) bool { return mapped[key] }) {
			return fmt.Errorf("CSM was started with %s loaded, which can change every answer CSM gets", name)
		}
	}
	return nil
}

// FinishPreloadEntries closes the check an earlier worker left open. It asks
// for the owners again and puts back every entry not proven foreign. A refusal
// says why the entries may no longer be removed. They then go back unasked. If
// somebody deleted the list, only what a package owns goes into a new one.
func FinishPreloadEntries(ctx context.Context, info platform.Info, refusal error) PreloadResult {
	check, saved, err := readPreloadCheck()
	if errors.Is(err, fs.ErrNotExist) && check.Saved == "" {
		return PreloadResult{Status: preloadUnchanged}
	}
	rec := actionlog.Record{Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile, FindingID: check.FindingID, Result: actionlog.Failed}
	var result PreloadResult
	if err == nil {
		rec.RecoveryPath = filepath.Join(hardeningUndoDir, check.Saved)
		rec.Undo = preloadUndo(rec.RecoveryPath)
		doubt := refusal
		// The list can change under the worker. What it learned is then void,
		// but the entries still have to go back.
		for range 3 {
			result = PreloadResult{Undo: rec.Undo}
			if err = check.finish(ctx, info, saved, doubt, &rec, &result); err == nil {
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
	if err = deleteUndoFile(preloadCheckFile); err != nil {
		result.Error = "closing the check: " + err.Error()
	}
	return result
}

var errPreloadListGone = errors.New("the list was deleted during the check, and nobody can say what belongs on it")

func (check preloadCheck) finish(ctx context.Context, info platform.Info, saved []byte, doubt error, rec *actionlog.Record, result *PreloadResult) error {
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
	held := withoutPreloadEntries(saved, check.Entries)
	if back := newPreloadEntries(content, preloadEntries(held)); len(back) > 0 {
		doubt = cmp.Or(doubt, fmt.Errorf("%s came back on the list during the check", strings.Join(back, ", ")))
	}
	doubt = cmp.Or(doubt, preloadLoaded(check.Entries))

	var plan preloadPlan
	if doubt == nil {
		askCtx, cancel := context.WithTimeout(ctx, preloadAskTimeout)
		plan, doubt = foreignLibraries(askCtx, info, check.Entries)
		cancel()
		// The tools loaded whatever was on the list while they ran.
		now, statErr := os.Lstat(preloadFile)
		if file == nil && !errors.Is(statErr, os.ErrNotExist) ||
			file != nil && (statErr != nil || fileResponseIdentity(now) != fileResponseIdentity(entry)) {
			return errors.New("the list changed during the check")
		}
	}
	plan.base = saved
	switch {
	case file == nil && doubt != nil:
		return fmt.Errorf("%w: %w", errPreloadListGone, doubt)
	case file == nil:
		plan.base = withLines(plan.owned)
	case doubt != nil:
		plan = preloadPlan{base: withoutPreloadEntries(saved, check.Unowned)}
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
	if bytes.Equal(text, content) && (file == nil || !blankPreload(text)) || file == nil && blankPreload(text) {
		result.Unwritten = true
		rec.After = rec.Before
	} else {
		after, replaceErr := plan.replace(ctx, entry, file, content, result)
		if replaceErr != nil {
			return replaceErr
		}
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
		result.Disowned = slices.DeleteFunc(slices.Clone(plan.names), func(name string) bool { return slices.Contains(check.Unowned, name) })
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
		result.Removed = newPreloadEntries(withLines(check.Unowned), preloadEntries(text))
		rec.Reason = "no trustworthy answer: " + result.Doubt
		if len(result.Removed) > 0 {
			rec.Reason = "no package owns " + strings.Join(result.Removed, ", ") + "; " + rec.Reason
		}
	}
	if check.Lock != 0 {
		result.Unlocked = !bytes.Equal(text, saved) || relockPreload(check.Lock) != nil
	}
	return nil
}

func withLines(names []string) []byte { return []byte(strings.Join(names, "\n")) }

func relockPreload(lock int) error {
	file, _, err := openPreload()
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return relockFile(file, lock)
}

func preloadCheckOpen() bool {
	_, err := os.Lstat(filepath.Join(hardeningUndoDir, preloadCheckFile))
	return err == nil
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
	Library string    `json:"library"` // empty if nobody could read it, which is never an owner's
	Owned   bool      `json:"owned,omitempty"`
	At      time.Time `json:"at"`
}

// preloadLibraryDigest names the content behind an entry. Unlike an inode it
// survives a reboot and a copy. It is empty when the content cannot be read.
func preloadLibraryDigest(name string) string {
	file, err := openSiteSettings(name, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return ""
	}
	// shortcut: a change past the first 64 MiB that keeps the size goes unseen, raise it for larger libraries.
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(file, 64<<20)); err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%x", info.Size(), h.Sum(nil))
}

func preloadAnswers(st *state.Store) map[string]preloadAnswer {
	answers := map[string]preloadAnswer{}
	if raw, ok := st.GetRaw(preloadAnswersKey); ok {
		if json.Unmarshal([]byte(raw), &answers) != nil {
			return map[string]preloadAnswer{}
		}
	}
	return answers
}

// settledPreload returns the names whose outcome still counts, and those among
// them that belong to a package.
func settledPreload(st *state.Store, names []string) (settled, owned []string) {
	answers := preloadAnswers(st)
	for i, encoded := range encodedPreloadNames(names) {
		answer, ok := answers[encoded]
		digest := preloadLibraryDigest(names[i])
		// Two failures to read say nothing about the content. They only
		// keep a library nobody can read from going off the list all day.
		if !ok || answer.Library != digest || (!answer.Owned || digest == "") && time.Since(answer.At) >= preloadDoubtTTL {
			continue
		}
		settled = append(settled, names[i])
		if answer.Owned && digest != "" {
			owned = append(owned, names[i])
		}
	}
	return settled, owned
}

// settlePreload remembers the outcome for names and forgets entries that are
// no longer among fresh.
func settlePreload(st *state.Store, fresh, names []string, owned bool) {
	answers := preloadAnswers(st)
	current := encodedPreloadNames(fresh)
	for name := range answers {
		if !slices.Contains(current, name) {
			delete(answers, name)
		}
	}
	for i, name := range encodedPreloadNames(names) {
		digest := preloadLibraryDigest(names[i])
		answers[name] = preloadAnswer{Library: digest, Owned: owned && digest != "", At: time.Now()}
	}
	raw, _ := json.Marshal(answers)
	st.SetRaw(preloadAnswersKey, string(raw))
}

var preloadCopyPattern = regexp.MustCompile(`ld\.so\.preload\.[0-9a-f]{64}`)

// runPreloadStep starts one worker and takes over what it wrote. The first
// worker has the new libraries loaded, and so has a second one if an entry is
// back on the list. Such a reply can be forged. It says nothing about owners,
// and only what the daemon sees on the list itself counts.
func runPreloadStep(ctx context.Context, cfg *config.Config, st *state.Store, req PreloadRequest) (PreloadResult, error) {
	ctx, cancel := context.WithTimeout(ctx, preloadTimeout)
	defer cancel()
	_, before, listed := unknownPreloadEntries(st)
	result, err := runPreloadWorker(ctx, cfg, req)
	if err != nil {
		actionlog.Write(actionlog.Record{
			Op: preloadOp, Actor: actionlog.Daemon, Target: preloadFile, FindingID: req.FindingID,
			Result: actionlog.Failed, Error: "not confirmed: " + err.Error(),
		})
		return PreloadResult{}, err
	}
	// Root runs this command, so take no more than the copy's name from a reply.
	if result.Undo != "" {
		name := cmp.Or(preloadCopyPattern.FindString(result.Undo), preloadCopyName(before))
		result.Undo = preloadUndo(filepath.Join(hardeningUndoDir, name))
	}
	trusted := req.Finish && len(listed) == 0
	if !trusted {
		result.Owned, result.Disowned, result.Doubt = nil, nil, ""
	}
	if req.Finish && !trusted {
		result.Doubt = strings.Join(listed, ", ") + " came back on the list during the check"
	}
	if !req.Finish {
		result.Removed = slices.DeleteFunc(result.Removed, func(name string) bool { return !slices.Contains(listed, name) })
	}
	_, _, now := unknownPreloadEntries(st)
	wrote := trusted || !req.Finish && len(result.Removed) > 0 &&
		!slices.ContainsFunc(now, func(name string) bool { return !slices.Contains(listed, name) })
	if wrote && result.Status == string(actionlog.Applied) && !result.Unwritten && len(preloadStillListed(result.Removed)) == 0 {
		// Without a reference the next look reports whatever CSM did not write
		// itself, also when the same entry is back.
		st.DeleteRaw(rootReferencePrefix + preloadFile)
		result.recordWrite()
	}
	return result, nil
}

// finishPreloadStep starts the second worker. Its answer counts once the check
// is closed.
func finishPreloadStep(ctx context.Context, cfg *config.Config, st *state.Store) (PreloadResult, error) {
	result, err := runPreloadStep(ctx, cfg, st, PreloadRequest{Known: []string{}, Finish: true})
	if err == nil && preloadCheckOpen() {
		err = errors.New(cmp.Or(result.Error, "the check is still open"))
	}
	if err != nil || result.Status != string(actionlog.Applied) {
		result.Owned = nil
	}
	return result, err
}

// FinishPreloadCheck closes a check that an earlier run left open, so that no
// packaged entry stays off the list. It runs whatever the settings are now.
func FinishPreloadCheck(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
	if st == nil || ctx.Err() != nil || !preloadCheckOpen() {
		return nil
	}
	result, err := finishPreloadStep(ctx, cfg, st)
	switch {
	case ctx.Err() != nil:
		return nil
	case err != nil:
		return []alert.Finding{preloadOpenFinding(err, result.Undo)}
	}
	_, _, fresh := unknownPreloadEntries(st)
	settlePreload(st, fresh, result.Owned, true)
	return append(preloadRemovedFindings(result), preloadOffFindings(result)...)
}

// RespondToPreload takes new unpackaged entries out of the preload file and
// returns the action finding. The caller leaves out suppressed findings.
func RespondToPreload(ctx context.Context, cfg *config.Config, st *state.Store, f alert.Finding) []alert.Finding {
	if !PreloadRemovalEnabled(cfg) || ctx.Err() != nil {
		return nil
	}
	found := FinishPreloadCheck(ctx, cfg, st)
	if preloadCheckOpen() {
		return found
	}
	known, content, fresh := unknownPreloadEntries(st)
	if len(fresh) == 0 {
		return found
	}
	req := PreloadRequest{Known: known, FindingID: alert.FindingID(f)}
	if cfg.AutoResponseDryRunEnabled() {
		acceptPreloadSnapshot(st, content)
		dryCtx, cancel := context.WithTimeout(ctx, preloadTimeout)
		defer cancel()
		RemoveNewPreloadEntries(dryCtx, platform.Detect(), req, true)
		return found
	}
	settled, owned := settledPreload(st, fresh)
	loaded := preloadLoaded(slices.DeleteFunc(slices.Clone(fresh), func(name string) bool { return slices.Contains(owned, name) }))
	req.Settled, req.Hold = settled, loaded == nil
	result, err := runPreloadStep(ctx, cfg, st, req)
	asked, undo := preloadCheckOpen(), result.Undo
	if asked && ctx.Err() == nil {
		result, err = finishPreloadStep(ctx, cfg, st)
	}
	if ctx.Err() != nil {
		return found
	}

	found = append(found, preloadRemovedFindings(result)...)
	if asked && err != nil {
		// Whatever becomes of the check, do not take the entries off again soon.
		settlePreload(st, fresh, fresh, false)
		return append(found, preloadOpenFinding(err, cmp.Or(result.Undo, undo)))
	}
	found = append(found, preloadOffFindings(result)...)
	back := preloadStillListed(result.Removed)
	doubtful := slices.DeleteFunc(preloadStillListed(fresh), func(name string) bool {
		_, why := judgePreload(name)
		return why != "" || slices.Contains(result.Owned, name) || slices.Contains(settled, name) && !slices.Contains(back, name)
	})
	if asked {
		settlePreload(st, fresh, result.Owned, true)
	}
	if asked || loaded != nil {
		settlePreload(st, fresh, doubtful, false)
	}
	if len(doubtful) == 0 {
		return found
	}
	why := cmp.Or(result.Error, "nothing")
	if !asked {
		why = fmt.Sprintf("the worker, which loads the library as well, said %q", why)
	}
	switch {
	case err != nil:
		why = fmt.Sprintf("the worker failed with %q", err)
	case len(back) > 0:
		why = "CSM took " + strings.Join(back, ", ") + " off the list, and it is still there or came back"
	case result.Doubt != "":
		why = result.Doubt
	case loaded != nil:
		why = loaded.Error()
	}
	stays := PreloadEntryFinding()
	stays.Message = preloadUnverified + preloadFile
	stays.Details = fmt.Sprintf("CSM left the entry in place: %s\nNo trustworthy answer says whether a package owns the library: %s.\nA hostile library on this list can change what programs on this server report, so check it from another system.",
		truncate(strings.Join(doubtful, ", "), 500), truncate(why, 500))
	return append(found, stays)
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
