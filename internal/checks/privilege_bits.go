package checks

import (
	"context"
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
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/systemdrun"
)

// PrivilegeBitsWorkerCommand is the csm subcommand that removes setuid and
// setgid bits added to packaged files. The daemon sees /usr read-only, so
// PID 1 starts it as a transient unit outside the sandbox. The daemon hands it
// only paths and package names; the worker asks the package system itself.
const PrivilegeBitsWorkerCommand = "privilege-bits-worker"

const (
	privilegeBitsTimeout = 5 * time.Minute
	// Room for every file of every checked package, so that files that cannot
	// be changed never crowd out the others.
	privilegeBitsRequestLimit = 8 << 20
)

var privilegeBitsFindingID = regexp.MustCompile(`^[0-9a-f]{0,64}$`)

// PrivilegeBitsFile is a packaged file reported with an added bit.
type PrivilegeBitsFile struct {
	Path      string `json:"path"`
	Package   string `json:"package"`
	FindingID string `json:"finding_id,omitempty"`
}

const privilegeBitsUnchanged = "unchanged"

// PrivilegeBitsResult is what happened to one file. Status is an action log
// result, or "unchanged" when the file no longer has an added bit.
type PrivilegeBitsResult struct {
	Path    string `json:"path"`
	Status  string `json:"status"`
	OldMode string `json:"old_mode,omitempty"`
	NewMode string `json:"new_mode,omitempty"`
	Error   string `json:"error,omitempty"`
}

type privilegeBitsRequest struct {
	Files []PrivilegeBitsFile `json:"files"`
}

type privilegeBitsReply struct {
	Results []PrivilegeBitsResult `json:"results"`
}

func (f PrivilegeBitsFile) validate() error {
	if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path || f.Path == "/" ||
		!pkgNameRe.MatchString(f.Package) || !privilegeBitsFindingID.MatchString(f.FindingID) {
		return errors.New("invalid privilege bits request")
	}
	return nil
}

// debianPrivilegedReleases are the releases debianPrivilegedPrograms was
// compared with. dpkg records no modes, so on any other release an unlisted
// bit can be one the package ships.
var debianPrivilegedReleases = map[platform.OSFamily][]string{
	platform.OSDebian: {"11", "12", "13"},
	platform.OSUbuntu: {"20.04", "22.04", "24.04", "26.04"},
}

func privilegeBitsTools(info platform.Info) (packageTools, error) {
	switch {
	case info.IsRHELFamily():
		return rpmTools, nil
	case !info.IsDebianFamily():
		return packageTools{}, errors.New("the package system is not supported")
	case !slices.Contains(debianPrivilegedReleases[info.OS], info.OSVersion):
		return packageTools{}, errors.New("the bits packages ship on this release are not known")
	}
	return debianTools, nil
}

// RemoveAddedPrivilegeBits takes away the setuid and setgid bits the packages
// do not ship, records each decision, and returns one result per file in order.
func RemoveAddedPrivilegeBits(ctx context.Context, info platform.Info, files []PrivilegeBitsFile, dryRun bool) []PrivilegeBitsResult {
	type inventory struct {
		packages []packagedFiles
		complete bool
	}
	inventories := map[string]inventory{}
	tools, toolsErr := privilegeBitsTools(info)
	results := make([]PrivilegeBitsResult, 0, len(files))
	for _, file := range files {
		rec := actionlog.Record{
			Op: "respond.remove_privilege_bits", Actor: actionlog.Daemon, Target: file.Path,
			FindingID: file.FindingID, Reason: "bit not shipped by package " + file.Package, Result: actionlog.Refused,
		}
		result := PrivilegeBitsResult{Path: file.Path}
		err := toolsErr
		if err == nil {
			inv, asked := inventories[file.Package]
			if !asked {
				inv.packages, inv.complete = tools.installed(ctx, []string{file.Package})
				inventories[file.Package] = inv
			}
			var shipped os.FileMode
			if shipped, err = shippedPrivilegeBits(inv.packages, inv.complete, file); err == nil {
				result.OldMode, result.NewMode, err = removePrivilegeBits(file.Path, shipped, dryRun, &rec)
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
		actionlog.Write(rec)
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
func removePrivilegeBits(path string, shipped os.FileMode, dryRun bool, rec *actionlog.Record) (oldMode, newMode string, err error) {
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
		return "", "", nil
	}
	// The other name can be a program that needs the bit.
	if stat.Nlink > 1 {
		return "", "", errors.New("the file has another hard link")
	}
	want := before.Mode() &^ added
	oldMode, newMode = octalMode(before.Mode()), octalMode(want)

	beforePrivilegeBitsChange()
	if err = sameNamedFile(dir, name, before); err != nil {
		return oldMode, newMode, err
	}
	if dryRun {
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
	rec.Undo = "chmod " + oldMode + " " + shellQuote(path)
	if err = sameNamedFile(dir, name, before); err != nil {
		rec.Undo = ""
		return oldMode, newMode, err
	}
	rec.Result = actionlog.Applied
	return oldMode, newMode, nil
}

func sameNamedFile(dir *safepath.Dir, name string, want os.FileInfo) error {
	got, err := dir.Stat(name)
	if err != nil {
		return err
	}
	if !os.SameFile(want, got) {
		return errors.New("the file was replaced while it was being checked")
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
	args, err := rootWorkerArgs(cfg, PrivilegeBitsWorkerCommand)
	if err != nil {
		return nil, err
	}
	// Without systemd-run there is no sandbox to leave. If there is one after
	// all, the change fails on the read-only mount and is recorded as failed.
	out, err := systemdrun.RunInput(ctx, lookPath, run, systemdrun.Options{RuntimeMax: privilegeBitsTimeout}, body, binary, args...)
	if err != nil {
		return nil, err
	}
	var reply privilegeBitsReply
	if err := jsonv2.Unmarshal(out, &reply, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, errors.New("invalid privilege bits worker reply")
	}
	return reply.Results, nil
}

// AutoRemovePrivilegeBits takes away setuid and setgid bits added to packaged
// files. It returns the action findings and the keys of the findings that no
// longer hold. The caller leaves out suppressed findings.
func AutoRemovePrivilegeBits(ctx context.Context, cfg *config.Config, findings []alert.Finding) (actions []alert.Finding, fixedKeys []string) {
	if cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.EnforcePermissions || cfg.ObserveMode() {
		return nil, nil
	}
	var files []PrivilegeBitsFile
	var keys []string
	for _, f := range findings {
		if f.Check != rpmTools.check && f.Check != debianTools.check {
			continue
		}
		path, pkg, ok := parsePkgIntegrityFinding(privilegedPackageFile, f.Message)
		file := PrivilegeBitsFile{Path: path, Package: pkg, FindingID: alert.FindingID(f)}
		if !ok || file.validate() != nil {
			continue
		}
		files, keys = append(files, file), append(keys, f.Key())
	}
	if len(files) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, privilegeBitsTimeout)
	defer cancel()
	if cfg.AutoResponseDryRunEnabled() {
		RemoveAddedPrivilegeBits(ctx, platform.Detect(), files, true)
		return nil, nil
	}
	results, err := runPrivilegeBitsWorker(ctx, cfg, files)
	if err == nil && !slices.EqualFunc(files, results, func(f PrivilegeBitsFile, r PrivilegeBitsResult) bool { return f.Path == r.Path }) {
		err = errors.New("the worker did not answer for every file")
	}
	if err != nil {
		for _, file := range files {
			actionlog.Write(actionlog.Record{
				Op: "respond.remove_privilege_bits", Actor: actionlog.Daemon, Target: file.Path, FindingID: file.FindingID,
				Reason: "bit not shipped by package " + file.Package, Result: actionlog.Failed, Error: "not confirmed: " + err.Error(),
			})
		}
		return nil, nil
	}
	for i, r := range results {
		switch r.Status {
		case string(actionlog.Applied):
			actions = append(actions, alert.Finding{
				Severity:  alert.Warning,
				Check:     "auto_response",
				Message:   fmt.Sprintf("AUTO-FIX: %s mode set to %s (was %s), removing a setuid or setgid bit package %s does not ship", r.Path, r.NewMode, r.OldMode, files[i].Package),
				Timestamp: time.Now(),
			})
			fixedKeys = append(fixedKeys, keys[i])
		case privilegeBitsUnchanged:
			fixedKeys = append(fixedKeys, keys[i])
		}
	}
	observeAutoResponse("privilege_bits", len(actions))
	return actions, fixedKeys
}
