package checks

import (
	"context"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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

// PrivilegeBitsWorkerCommand is the csm subcommand that removes setuid and
// setgid bits added to packaged files. The daemon sees /usr read-only, so
// PID 1 starts it as a transient unit outside the sandbox. The daemon hands it
// only paths and package names; the worker asks the package system itself.
const PrivilegeBitsWorkerCommand = "privilege-bits-worker"

const (
	privilegeBitsTimeout = 5 * time.Minute
	// Bound each request independently of the size of the scan.
	privilegeBitsRequestLimit = 8 << 20
)

var privilegeBitsFindingID = regexp.MustCompile(`^[0-9a-f]{0,64}$`)

// PrivilegeBitsFile is a packaged file reported with an added bit.
type PrivilegeBitsFile struct {
	Path      string        `json:"path"`
	Package   string        `json:"package"`
	FindingID string        `json:"finding_id,omitempty"`
	RulesID   workerRulesID `json:"rules_id,omitempty"`
}

const privilegeBitsUnchanged = "unchanged"

var errPrivilegeRulesUnreadable = errors.New("cannot read suppression rules for package permissions")

// PrivilegeBitsResult is what happened to one file. Status is an action log
// result, or "unchanged" when the file no longer has an added bit.
type PrivilegeBitsResult struct {
	Path            string `json:"path"`
	Status          string `json:"status"`
	OldMode         string `json:"old_mode,omitempty"`
	NewMode         string `json:"new_mode,omitempty"`
	Error           string `json:"error,omitempty"`
	RulesUnreadable bool   `json:"rules_unreadable,omitempty"`
}

type privilegeBitsRequest struct {
	Files []PrivilegeBitsFile `json:"files"`
}

type privilegeBitsReply struct {
	Results []PrivilegeBitsResult `json:"results"`
}

func (f PrivilegeBitsFile) validate() error {
	if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path || f.Path == "/" ||
		!utf8.ValidString(f.Path) || strings.ContainsRune(f.Path, 0) ||
		!pkgNameRe.MatchString(f.Package) || !privilegeBitsFindingID.MatchString(f.FindingID) {
		return errors.New("invalid privilege bits request")
	}
	return nil
}

// The Debian mode table covers only the packages the scanner checks.
// binary:Package may include a multiarch suffix.
func checkedPackage(info platform.Info, pkg string) bool {
	if info.PackageFormat() == platform.FormatDeb {
		base, _, _ := strings.Cut(pkg, ":")
		return slices.Contains(debianCriticalPackages, base)
	}
	return slices.Contains(rpmCriticalPackages, pkg)
}

// debianPrivilegedReleases are the releases debianPrivilegedPrograms was
// compared with. dpkg records no modes, so on any other release an unlisted
// bit can be one the package ships. Run scripts/debian-privilege-bits.sh before
// adding a release.
var debianPrivilegedReleases = map[platform.OSFamily][]string{
	platform.OSDebian: {"11", "12", "13"},
	platform.OSUbuntu: {
		"20.04", "20.10", "21.04", "21.10", "22.04", "22.10", "23.04", "23.10",
		"24.04", "24.10", "25.04", "25.10", "26.04", "26.10",
	},
}

func knownDebianPrivilegeBits(info platform.Info) bool {
	return slices.Contains(debianPrivilegedReleases[info.OS], info.OSVersion)
}

func privilegeBitsTools(info platform.Info) (packageTools, error) {
	switch {
	case info.PackageFormat() == platform.FormatRPM:
		return rpmTools, nil
	case info.PackageFormat() != platform.FormatDeb:
		return packageTools{}, errors.New("the package system is not supported")
	case !knownDebianPrivilegeBits(info):
		return packageTools{}, errors.New("the bits packages ship on this release are not known")
	}
	return debianToolsFor(info), nil
}

// RemoveAddedPrivilegeBits takes away the setuid and setgid bits the packages
// do not ship, records each decision, and returns one result per file in order.
func RemoveAddedPrivilegeBits(ctx context.Context, info platform.Info, files []PrivilegeBitsFile, cfg *config.Config) []PrivilegeBitsResult {
	type inventory struct {
		packages []packagedFiles
		complete bool
	}
	inventories := map[string]inventory{}
	tools, toolsErr := privilegeBitsTools(info)
	source := rulesID(suppressionDir(cfg))
	results := make([]PrivilegeBitsResult, 0, len(files))
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			// Cancellation leaves the remaining files unexamined. Do not
			// hold shutdown for a separate log write per skipped file.
			results = append(results, PrivilegeBitsResult{Path: file.Path, Status: string(actionlog.Refused), Error: err.Error()})
			continue
		}
		rec := actionlog.Record{
			Op: "respond.remove_privilege_bits", Actor: actionlog.Daemon, Target: file.Path,
			FindingID: file.FindingID, Reason: "bit not shipped by package " + file.Package, Result: actionlog.Refused,
		}
		result := PrivilegeBitsResult{Path: file.Path}
		err := toolsErr
		if file.RulesID != "" && file.RulesID != source {
			err = errWorkerRulesMismatch
			result.RulesUnreadable = true
		}
		if err == nil && !checkedPackage(info, file.Package) {
			err = errors.New("package outside the checked inventory")
		}
		if err == nil {
			inv, asked := inventories[file.Package]
			if !asked {
				queryCtx, cancel := context.WithTimeout(ctx, pkgVerifyTimeout)
				inv.packages, inv.complete = tools.installed(queryCtx, []string{file.Package})
				cancel()
				inventories[file.Package] = inv
			}
			var shipped os.FileMode
			if shipped, err = shippedPrivilegeBits(inv.packages, inv.complete, file); err == nil {
				result.OldMode, result.NewMode, err = removePrivilegeBits(ctx, cfg, tools.check, file.Path, shipped, &rec)
				result.RulesUnreadable = errors.Is(err, errPrivilegeRulesUnreadable)
			}
		}
		if err == nil && result.OldMode == "" {
			result.Status = privilegeBitsUnchanged
			results = append(results, result)
			continue
		}
		result.Status = string(rec.Result)
		if err != nil {
			result.Error, rec.Error = err.Error(), err.Error()
		}
		results = append(results, result)
		if rec.Result == actionlog.DryRun {
			RecordPreview(rec)
		} else {
			actionlog.Write(rec)
		}
	}
	return results
}

func shippedPrivilegeBits(packages []packagedFiles, complete bool, file PrivilegeBitsFile) (os.FileMode, error) {
	if !complete {
		return 0, fmt.Errorf("the answer about package %s is incomplete", file.Package)
	}
	var shipped os.FileMode
	listed := false
	for _, p := range packages {
		if bits, ok := p.bits[file.Path]; ok {
			listed = true
			shipped |= bits
		}
	}
	if !listed {
		return 0, fmt.Errorf("package %s does not list the file", file.Package)
	}
	return shipped, nil
}

// beforePrivilegeBitsChange lets a test swap the path once the file is open.
var beforePrivilegeBitsChange = func() {}

// removePrivilegeBits changes only the file it opened, and only while path
// still names that file. It returns the old and new mode, or empty modes when
// there was nothing to remove, and fills in rec.
func removePrivilegeBits(ctx context.Context, cfg *config.Config, check, path string, shipped os.FileMode, rec *actionlog.Record) (oldMode, newMode string, err error) {
	// Older releases list /bin/su while /bin is a link. The directory may be
	// reached through links, the file itself may not be one.
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", "", err
	}
	dir, err := safepath.OpenDirNoFollow(parent)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = dir.Close() }()
	name := filepath.Base(path)
	file, err := dir.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = file.Close() }()
	before, err := file.Stat()
	if err != nil {
		return "", "", err
	}
	rec.Before = actionlog.FromInfo(before)
	stat, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() {
		return "", "", errors.New("not a regular file")
	}
	added := before.Mode() & privilegeBits &^ shipped
	if added == 0 {
		return "", "", sameNamedFile(path, before)
	}
	// The other name can be a program that needs the bit.
	if stat.Nlink > 1 {
		return "", "", errors.New("the file has another hard link")
	}
	want := before.Mode() &^ added
	oldMode, newMode = octalMode(before.Mode()), octalMode(want)

	beforePrivilegeBitsChange()
	// The package inventory can take minutes after the daemon checks the
	// rules. Check again in the worker before validating the pinned file.
	suppressed, err := state.SuppressedAt(suppressionDir(cfg), alert.Finding{Check: check, FilePath: path})
	if err != nil {
		return oldMode, newMode, fmt.Errorf("%w: %w", errPrivilegeRulesUnreadable, err)
	}
	if suppressed {
		return oldMode, newMode, errFileResponseSuppressed
	}
	if err = sameNamedFile(path, before); err != nil {
		return oldMode, newMode, err
	}
	if err = ctx.Err(); err != nil {
		return oldMode, newMode, err
	}
	if ResponseDryRun(cfg) {
		rec.Result = actionlog.DryRun
		return oldMode, newMode, nil
	}
	rec.Result = actionlog.Failed
	if err = chmodFunc(file, want); err != nil {
		return oldMode, newMode, err
	}
	after, err := file.Stat()
	if err != nil {
		return oldMode, newMode, err
	}
	rec.After = actionlog.FromInfo(after)
	if after.Mode() != want {
		return oldMode, newMode, fmt.Errorf("the file has mode %s after the change", octalMode(after.Mode()))
	}
	// Chmod changes ctime. Compare the remaining metadata before offering
	// an undo that would restore privileges to this program.
	current, ok := after.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != current.Uid || stat.Gid != current.Gid || !sameContentShape(before, after) {
		return oldMode, newMode, errors.New("file contents or ownership changed during chmod")
	}
	if err = sameNamedFile(path, after); err != nil {
		return oldMode, newMode, err
	}
	rec.Undo = "chmod " + oldMode + " " + shellQuote(path)
	rec.Result = actionlog.Applied
	return oldMode, newMode, nil
}

// Recheck the full name because a pinned directory can itself move. Reusing
// a stale mode could put back permissions another writer just removed.
func sameNamedFile(path string, want os.FileInfo) error {
	got, err := osFS.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(want, got) {
		return errors.New("the file was replaced while it was being checked")
	}
	stat, ok := got.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 || got.Mode() != want.Mode() || !SameFileVersion(want, got) {
		return errors.New("the file changed while it was being checked")
	}
	return nil
}

func octalMode(mode os.FileMode) string {
	bits := uint32(mode.Perm())
	for _, b := range []struct {
		flag os.FileMode
		bit  uint32
	}{{os.ModeSetuid, syscall.S_ISUID}, {os.ModeSetgid, syscall.S_ISGID}, {os.ModeSticky, syscall.S_ISVTX}} {
		if mode&b.flag != 0 {
			bits |= b.bit
		}
	}
	return fmt.Sprintf("%04o", bits)
}

// HandlePrivilegeBits reads one request from in, runs remove on it, and writes
// the results to out as JSON. Nothing runs unless the whole request is valid.
func HandlePrivilegeBits(in io.Reader, out io.Writer, remove func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error)) error {
	body, err := io.ReadAll(io.LimitReader(in, privilegeBitsRequestLimit+1))
	if err != nil {
		return err
	}
	if len(body) > privilegeBitsRequestLimit {
		return errors.New("privilege bits request exceeds limit")
	}
	var req privilegeBitsRequest
	if err = jsonv2.Unmarshal(body, &req, jsonv2.RejectUnknownMembers(true)); err != nil || len(req.Files) == 0 {
		return errors.New("invalid privilege bits request")
	}
	for _, file := range req.Files {
		if err = file.validate(); err != nil {
			return err
		}
	}
	results, err := remove(req.Files)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(privilegeBitsReply{Results: results})
}

// runPrivilegeBitsWorker lets tests stand in for the root worker.
var runPrivilegeBitsWorker = func(ctx context.Context, cfg *config.Config, files []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return launchPrivilegeBitsWorker(ctx, binary, cfg, exec.LookPath, RunWorkerCommand, files)
}

func launchPrivilegeBitsWorker(ctx context.Context, binary string, cfg *config.Config, lookPath systemdrun.LookPathFunc, run systemdrun.InputRunnerFunc, files []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
	body, err := json.Marshal(privilegeBitsRequest{Files: files})
	if err != nil {
		return nil, err
	}
	out, err := runRootUnit(ctx, binary, cfg, lookPath, run, PrivilegeBitsWorkerCommand, "csm-privilege-bits-", privilegeBitsTimeout, body)
	if err != nil {
		return nil, err
	}
	var reply privilegeBitsReply
	if err := jsonv2.Unmarshal(out, &reply, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, errors.New("invalid privilege bits worker reply")
	}
	return reply.Results, nil
}

// runRootUnit runs a csm worker command as a transient unit outside the
// sandbox, with body on stdin, and returns its stdout.
func runRootUnit(ctx context.Context, binary string, cfg *config.Config, lookPath systemdrun.LookPathFunc, run systemdrun.InputRunnerFunc, command, unitPrefix string, timeout time.Duration, body []byte) ([]byte, error) {
	args, err := rootWorkerArgs(cfg, command)
	if err != nil {
		return nil, err
	}
	// CommandContext kills systemd-run, not the service started by PID 1.
	// Stop only this invocation, even if a later scan is already running.
	unit := unitPrefix + rand.Text() + ".service"
	opt := systemdrun.Options{Unit: unit, RuntimeMax: timeout, Properties: []string{"PartOf=csm.service"}}
	runUnit := func(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
		out, runErr := run(ctx, input, name, args...)
		if ctx.Err() != nil && slices.Contains(args, "--unit="+unit) {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctl, stopErr := lookPath("systemctl")
			if stopErr == nil {
				_, stopErr = run(stopCtx, nil, ctl, "stop", unit)
			}
			return nil, errors.Join(ctx.Err(), stopErr)
		}
		return out, runErr
	}
	return systemdrun.RunInput(ctx, lookPath, runUnit, opt, body, binary, args...)
}

// PrivilegeBitsEnabled is the permission policy shared by the scan and the
// worker, which may load a newer configuration.
func PrivilegeBitsEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.AutoResponse.Enabled && cfg.AutoResponse.EnforcePermissions && !cfg.ObserveMode()
}

// Count encoded bytes, including escaped path characters. A single oversized
// entry must fail by itself so the next file still gets a turn.
func privilegeBitsBatchLen(files []PrivilegeBitsFile) int {
	size := len(`{"files":[]}`)
	for i, file := range files {
		entry, _ := json.Marshal(file)
		size += len(entry)
		if size > privilegeBitsRequestLimit {
			return max(i, 1)
		}
		size++ // comma before the next entry
	}
	return len(files)
}

func (r PrivilegeBitsResult) confirmed() bool {
	if r.Error != "" {
		return false
	}
	if r.Status == privilegeBitsUnchanged {
		return r.OldMode == "" && r.NewMode == ""
	}
	if r.Status != string(actionlog.Applied) || len(r.OldMode) != 4 || len(r.NewMode) != 4 {
		return false
	}
	old, oldErr := strconv.ParseUint(r.OldMode, 8, 12)
	newMode, newErr := strconv.ParseUint(r.NewMode, 8, 12)
	removed := old &^ newMode
	return oldErr == nil && newErr == nil && removed != 0 && removed&^0o6000 == 0 && newMode&^old == 0
}

// AutoRemovePrivilegeBits takes away setuid and setgid bits added to packaged
// files. It returns the action findings and the keys of the findings that no
// longer hold. The caller leaves out suppressed findings.
func AutoRemovePrivilegeBits(ctx context.Context, cfg *config.Config, findings []alert.Finding) (actions []alert.Finding, fixedKeys []string) {
	if !PrivilegeBitsEnabled(cfg) || ctx.Err() != nil {
		return nil, nil
	}
	var files []PrivilegeBitsFile
	var keys []string
	source := rulesID(suppressionDir(cfg))
	for _, f := range findings {
		if f.ScanCarryForward || (f.Check != rpmTools.check && f.Check != debianTools.check) {
			continue
		}
		path, pkg, ok := parsePkgIntegrityFinding(privilegedPackageFile, f.Message)
		file := PrivilegeBitsFile{Path: path, Package: pkg, FindingID: alert.FindingID(f), RulesID: source}
		if !ok || file.validate() != nil || (f.FilePath != "" && f.FilePath != path) {
			continue
		}
		files, keys = append(files, file), append(keys, f.Key())
	}
	if len(files) == 0 {
		return nil, nil
	}
	for len(files) > 0 && ctx.Err() == nil {
		if ResponseDryRun(cfg) {
			// A second reload must not turn a preview in the daemon
			// into a live change outside the worker.
			preview := *cfg
			preview.AutoResponse.DryRun = new(true)
			previewCtx, cancel := context.WithTimeout(ctx, privilegeBitsTimeout)
			RemoveAddedPrivilegeBits(previewCtx, platform.Detect(), files, &preview)
			cancel()
			break
		}
		n := privilegeBitsBatchLen(files)
		batchActions, fixed := applyPrivilegeBitsBatch(ctx, cfg, files[:n], keys[:n])
		actions = append(actions, batchActions...)
		fixedKeys = append(fixedKeys, fixed...)
		files, keys = files[n:], keys[n:]
	}
	observeFileResponseActions("privilege_bits", actions)
	return actions, fixedKeys
}

func applyPrivilegeBitsBatch(ctx context.Context, cfg *config.Config, files []PrivilegeBitsFile, keys []string) (actions []alert.Finding, fixedKeys []string) {
	ctx, cancel := context.WithTimeout(ctx, privilegeBitsTimeout)
	defer cancel()
	results, err := runPrivilegeBitsWorker(ctx, cfg, files)
	if err == nil && !slices.EqualFunc(files, results, func(f PrivilegeBitsFile, r PrivilegeBitsResult) bool { return f.Path == r.Path }) {
		err = errors.New("the worker did not answer for every file")
	}
	if err != nil {
		for i, file := range files {
			if ctx.Err() != nil {
				remaining := uint64(len(files[i:]))
				actionlog.Write(actionlog.Record{
					Op: "respond.remove_privilege_bits", Actor: actionlog.Daemon, Result: actionlog.Failed,
					Count: remaining,
					Error: fmt.Sprintf("not confirmed for %d files: %v", remaining, err),
				})
				break
			}
			actionlog.Write(actionlog.Record{
				Op: "respond.remove_privilege_bits", Actor: actionlog.Daemon, Target: file.Path, FindingID: file.FindingID,
				Reason: "bit not shipped by package " + file.Package, Result: actionlog.Failed, Error: "not confirmed: " + err.Error(),
			})
		}
		return nil, nil
	}
	for i, r := range results {
		if r.RulesUnreadable {
			// Only the daemon shares the hourly notice with other responses.
			if paused := suppressionsPause(suppressionDir(cfg), errPrivilegeRulesUnreadable); paused != nil {
				actions = append(actions, *paused)
			}
			continue
		}
		if !r.confirmed() {
			continue
		}
		fixedKeys = append(fixedKeys, keys[i])
		if r.Status == string(actionlog.Applied) {
			actions = append(actions, alert.Finding{
				Severity:  alert.Warning,
				Check:     "auto_response",
				Message:   fmt.Sprintf("AUTO-FIX: %s mode set to %s (was %s), removing a setuid or setgid bit package %s does not ship", r.Path, r.NewMode, r.OldMode, files[i].Package),
				Timestamp: time.Now(),
			})
		}
	}
	return actions, fixedKeys
}
