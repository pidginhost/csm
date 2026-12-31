package checks

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/quarantinefs"
	"github.com/pidginhost/csm/internal/safepath"
)

// Virtual patching for web-exposed files.
//
// A confirmed web_exposed_* finding means a visitor can download a sensitive
// file. Rather than delete the customer's file, CSM can write an .htaccess
// "Require all denied" rule that blocks HTTP access while leaving the file on
// disk (so the application, which reads it from the filesystem, keeps working).
//
// Every write records rollback metadata under the quarantine pre_clean dir so
// the existing /api/v1/quarantine-restore path can restore an existing file or
// remove one CSM created. Gating (off/manual/auto + dry_run) lives in callers.

// chownFunc is overridable in tests. It receives the already-open temporary
// file so ownership cannot be redirected through a path swap.
var chownFunc = func(file *os.File, uid, gid int) error {
	return file.Chown(uid, gid)
}

// virtualPatchBeforeCommitForTest simulates a customer or deploy process
// changing .htaccess between the initial read and the atomic commit.
var virtualPatchBeforeCommitForTest func(string, string)

// virtualPatchAfterBackupForTest acts as the account owner between the
// durable backup and the first write in the account's directory.
var virtualPatchAfterBackupForTest func()

var syncVirtualPatchDirectory = (*safepath.Dir).Sync

const maxVirtualPatchHtaccessSize = 4 << 20

const (
	QuarantineRestoreReplaceIfUnchanged = "replace_if_unchanged"
	QuarantineRestoreRemoveIfUnchanged  = "remove_if_unchanged"
)

const (
	vpBeginFile = "# BEGIN CSM exposed-file virtual-patch"
	vpEndFile   = "# END CSM exposed-file virtual-patch"
	vpBeginDir  = "# BEGIN CSM exposed-file virtual-patch: deny directory"
	vpEndDir    = "# END CSM exposed-file virtual-patch: deny directory"
	// The parent block lives one directory up, outside anything a backup
	// plugin owns, so it survives the plugin rewriting its own .htaccess.
	vpBeginParent = "# BEGIN CSM exposed-file virtual-patch: deny archive extension"
	vpEndParent   = "# END CSM exposed-file virtual-patch: deny archive extension"
)

const virtualPatchAlreadyApplied = "already virtual-patched"

var errVirtualPatchAlreadyApplied = errors.New(virtualPatchAlreadyApplied)

// virtualPatchRevertedPrefix marks the finding raised when CSM has to write a
// deny block it already wrote once. Backup plugins own the .htaccess inside
// their own directory and rewrite it on every run, so the deny disappears and
// the archives are downloadable again until the next scan.
const virtualPatchRevertedPrefix = "VIRTUAL-PATCH re-applied after revert:"

var ErrVirtualPatchRestoreConflict = errors.New("virtual-patch restore conflicts with current .htaccess")

var errVirtualPatchRollbackIncomplete = errors.New("virtual-patch rollback incomplete")

type htaccessState struct {
	content []byte
	info    os.FileInfo
	existed bool
	uid     int
	gid     int
	mode    os.FileMode
}

type virtualPatchBackup struct {
	itemPath string
	metaPath string
}

// vpExposedChecks are the web_exposed_* finding names eligible for virtual
// patching -- every web-reachable file class the detector reports.
var vpExposedChecks = map[string]bool{
	"web_exposed_repo_metadata":  true,
	"web_exposed_config_leak":    true,
	"web_exposed_db_dump":        true,
	"web_exposed_sample_sql":     true,
	"web_exposed_backup_archive": true,
	"web_exposed_source_backup":  true,
	"web_exposed_phpinfo":        true,
}

func isVirtualPatchableExposedCheck(check string) bool { return vpExposedChecks[check] }

// VirtualPatchExposedFile writes an .htaccess "Require all denied" rule that
// blocks HTTP download of a confirmed web-exposed file without modifying the
// file itself. For an archive inside a known backup-plugin directory the whole
// directory is denied. Returns Success=false with an "already" error when all
// applicable rules are already present (idempotent no-op).
func VirtualPatchExposedFile(filePath string) RemediationResult {
	return virtualPatchExposedFile(filePath, applyHtaccessDeny)
}

// previewVirtualPatchExposedFile plans the .htaccess changes
// VirtualPatchExposedFile would write and returns their unified diff, plus a
// line for each one apply would fail to write. It writes nothing. A change
// that cannot be shown fails the whole preview.
func previewVirtualPatchExposedFile(filePath string, planned map[string][]byte, alertPreview bool) (RemediationResult, string) {
	var out strings.Builder
	var unrenderable error
	// Retain only generated rules between findings. Each read is bounded by
	// the same size limit as apply, even when many files share one directory.
	pending := make(map[string][]byte)
	res := virtualPatchExposedFile(filePath, func(dir string, pinned *safepath.Dir, block []byte) (bool, error) {
		htaccess, state, patched, err := planHtaccessDeny(dir, pinned, block, planned[dir])
		if err != nil {
			if !errors.Is(err, errVirtualPatchAlreadyApplied) {
				fmt.Fprintf(&out, "%s would not be written: %s\n", DisplayField(filepath.Join(dir, ".htaccess")), DisplayField(err.Error()))
			}
			return false, err
		}
		var diff string
		if alertPreview {
			diff, err = renderAlertDenyDiff(htaccess, state.content, patched, block)
		} else {
			diff, err = renderChangeDiff(htaccess, state.content, patched)
		}
		if err != nil {
			unrenderable = fmt.Errorf("cannot preview %s: %w", htaccess, err)
			return false, unrenderable
		}
		out.WriteString(diff)
		pending[dir] = block
		return false, nil
	})
	if unrenderable != nil {
		return RemediationResult{Error: unrenderable.Error()}, ""
	}
	if res.Success && len(pending) == 0 {
		// The primary deny already exists and the only missing deny was
		// refused. There is no change to present as a successful preview.
		return RemediationResult{Error: res.Description}, ""
	}
	for dir, block := range pending {
		planned[dir] = append(planned[dir], block...)
	}
	return res, out.String()
}

// htaccessDenyFunc handles one deny block for the .htaccess in dir. pinned is
// that directory held open: the account can swap what the path leads to.
type htaccessDenyFunc func(dir string, pinned *safepath.Dir, block []byte) (bool, error)

// virtualPatchExposedFile resolves which deny blocks filePath needs and hands
// each to deny, which writes it or previews it.
func virtualPatchExposedFile(filePath string, deny htaccessDenyFunc) RemediationResult {
	roots := effectiveFixRoots(fixHtaccessAllowedRoots)
	path, err := sanitizeFixPath(filePath, roots)
	if err != nil {
		return RemediationResult{Error: err.Error()}
	}
	// A hard link can keep the file identity through a directory swap.
	// Pin both write destinations before checking the file itself.
	dir := filepath.Dir(path)
	var parent, pinned *safepath.Dir
	if isKnownBackupPluginDir(dir) {
		parent, err = safepath.OpenDirNoFollow(filepath.Dir(dir))
		if err == nil {
			defer func() { _ = parent.Close() }()
			pinned, err = parent.Walk(filepath.Base(dir))
		}
	} else {
		pinned, err = safepath.OpenDirNoFollow(dir)
	}
	if err != nil {
		return RemediationResult{Error: fmt.Sprintf("opening target directory: %v", err)}
	}
	defer func() { _ = pinned.Close() }()
	resolved, targetInfo, err := resolveExistingFixPath(path, roots)
	if err != nil {
		return RemediationResult{Error: err.Error()}
	}
	if !targetInfo.Mode().IsRegular() {
		return RemediationResult{Error: "virtual-patch target is not a regular file"}
	}
	if resolved != path {
		return RemediationResult{Error: "directory changed while checking virtual-patch"}
	}
	if err = virtualPatchDirUnchanged(dir, pinned); err != nil {
		return RemediationResult{Error: err.Error()}
	}
	name := filepath.Base(path)
	current, err := pinned.Stat(name)
	if err != nil || !sameFileIdentity(current, targetInfo) {
		return RemediationResult{Error: "file changed while checking virtual-patch"}
	}
	// A repository directory is denied whole: denying only the marker file
	// would leave objects, refs and config downloadable.
	dirDeny := isKnownBackupPluginDir(dir) || isRepoMetadataDir(dir)

	if !dirDeny {
		if nameErr := validDenyName(name); nameErr != nil {
			return RemediationResult{Error: nameErr.Error()}
		}
	}

	block := buildDenyBlock(name, dirDeny)
	reverted, err := deny(dir, pinned, block)
	if errors.Is(err, errFileResponseSuppressed) {
		return RemediationResult{}
	}
	primaryChanged := err == nil
	if err != nil && !errors.Is(err, errVirtualPatchAlreadyApplied) {
		return RemediationResult{Error: err.Error()}
	}

	denied := name
	if dirDeny {
		denied = filepath.Base(dir) + "/ (whole directory)"
	}
	parentChanged := false
	parentNote := ""
	if parent != nil {
		if err := virtualPatchDirUnchanged(dir, pinned); err != nil {
			return RemediationResult{Error: err.Error()}
		}
		parentChanged, parentNote = denyArchiveExtensionInParent(dir, parent, deny)
	}
	if err := virtualPatchDirUnchanged(dir, pinned); err != nil {
		return RemediationResult{Error: err.Error()}
	}
	if !primaryChanged && !parentChanged && parentNote == "" {
		return RemediationResult{Error: virtualPatchAlreadyApplied}
	}

	verb := "Wrote"
	if !primaryChanged {
		verb = "Kept existing"
	}
	description := fmt.Sprintf("%s Require all denied for %s in %s", verb, denied, filepath.Join(dir, ".htaccess"))
	if parentNote != "" {
		description += "; " + parentNote
	}
	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("denied HTTP access to %s", denied),
		Description: description,
		Reverted:    reverted,
	}
}

// applyHtaccessDeny appends block to the .htaccess in dir unless the complete
// block is already present, keeping a restorable pre-patch copy. It reports
// whether an earlier CSM block had been removed or damaged in that file.
func applyHtaccessDeny(dir string, pinned *safepath.Dir, block []byte) (bool, error) {
	return applyHtaccessDenyWithPolicy(dir, pinned, block, nil)
}

func applyHtaccessDenyWithPolicy(dir string, pinned *safepath.Dir, block []byte, canCommit func() bool) (bool, error) {
	htaccess, state, newContent, err := planHtaccessDeny(dir, pinned, block, nil)
	if err != nil {
		return false, err
	}
	reverted := priorPrePatchBackupExists(htaccess, block)

	if canCommit != nil && !canCommit() {
		return false, errFileResponseSuppressed
	}
	backup, created, err := backupHtaccessBeforePatch(htaccess, state, newContent)
	if err != nil {
		return false, err
	}
	keepBackup := !created
	defer func() {
		if !keepBackup {
			backup.remove()
		}
	}()

	if virtualPatchAfterBackupForTest != nil {
		virtualPatchAfterBackupForTest()
	}
	tmp, tempState, err := writeVirtualPatchTemp(pinned, newContent, state)
	if err != nil {
		return false, err
	}
	if virtualPatchBeforeCommitForTest != nil {
		virtualPatchBeforeCommitForTest(htaccess, filepath.Join(dir, tmp))
	}
	// The operator may have saved a rule while the backup was syncing.
	if canCommit != nil && !canCommit() {
		removeVirtualPatchTemp(pinned, tmp, tempState)
		return false, errFileResponseSuppressed
	}
	if err := commitVirtualPatchTemp(dir, pinned, tmp, state, tempState); err != nil {
		removeVirtualPatchTemp(pinned, tmp, tempState)
		if errors.Is(err, errVirtualPatchRollbackIncomplete) {
			keepBackup = true
		}
		return false, err
	}
	keepBackup = true
	if err := syncVirtualPatchDirectory(pinned); err != nil {
		return false, fmt.Errorf("virtual-patch installed but directory sync failed; backup retained at %s: %w", backup.itemPath, err)
	}
	return reverted, nil
}

// planHtaccessDeny reads the .htaccess in dir and returns its path, its
// current state and the content the block would leave there. Apply and
// preview both use it, so a preview shows the bytes apply writes.
func planHtaccessDeny(dir string, pinned *safepath.Dir, block, planned []byte) (string, htaccessState, []byte, error) {
	htaccess := filepath.Join(dir, ".htaccess")
	if _, err := sanitizeFixPath(htaccess, effectiveFixRoots(fixHtaccessAllowedRoots)); err != nil {
		return "", htaccessState{}, nil, err
	}
	state, err := readHtaccessState(htaccess, pinned)
	if err != nil {
		return "", htaccessState{}, nil, err
	}
	if len(planned) != 0 {
		state.content = patchedHtaccessContent(state.content, state.existed, planned)
		state.existed = true
	}
	if state.existed && containsHtaccessBlock(state.content, block) {
		return "", htaccessState{}, nil, errVirtualPatchAlreadyApplied
	}
	newContent := patchedHtaccessContent(state.content, state.existed, block)
	if len(newContent) > maxVirtualPatchHtaccessSize {
		return "", htaccessState{}, nil, fmt.Errorf("refusing patched .htaccess larger than %d bytes", maxVirtualPatchHtaccessSize)
	}
	return htaccess, state, newContent, nil
}

// backupPluginArchiveExt maps a backup-plugin directory to the archive
// extension that can safely be denied from the parent directory. Plugins
// writing .zip or .gz are absent on purpose: wp-content serves those
// legitimately, so a parent-level deny would break working downloads. The
// plugin-directory deny still covers them.
var backupPluginArchiveExt = map[string]string{
	"ai1wm-backups": ".wpress",
}

// denyArchiveExtensionInParent writes the durable half of the protection into
// the parent directory, which the plugin does not own. It never fails the
// caller: the plugin-directory deny is the immediate protection and must not
// be given up because the parent could not be written.
func denyArchiveExtensionInParent(dir string, pinned *safepath.Dir, deny htaccessDenyFunc) (bool, string) {
	ext, ok := backupPluginArchiveExt[strings.ToLower(filepath.Base(dir))]
	if !ok {
		return false, ""
	}
	parent := filepath.Dir(dir)
	reverted, err := deny(parent, pinned, buildParentExtensionDenyBlock(ext))
	switch {
	case err == nil:
		if reverted {
			return true, fmt.Sprintf("re-applied the durable %s deny under %s", ext, parent)
		}
		return true, fmt.Sprintf("also denied %s under %s", ext, parent)
	case errors.Is(err, errVirtualPatchAlreadyApplied), errors.Is(err, errFileResponseSuppressed):
		return false, ""
	default:
		return false, fmt.Sprintf("durable %s deny in %s could not be written: %v", ext, filepath.Join(parent, ".htaccess"), err)
	}
}

func buildParentExtensionDenyBlock(ext string) []byte {
	return []byte(fmt.Sprintf("%s %s\n<FilesMatch \"\\%s$\">\nRequire all denied\n</FilesMatch>\n%s %s\n",
		vpBeginParent, ext, ext, vpEndParent, ext))
}

func patchedHtaccessContent(content []byte, existed bool, block []byte) []byte {
	if !existed {
		return append([]byte(nil), block...)
	}
	base := ensureTrailingNewline(append([]byte(nil), content...))
	return append(base, block...)
}

// priorPrePatchBackupExists reports whether CSM previously wrote this exact
// block to this .htaccess. Reconstructing the recorded post-patch hash avoids
// treating a first patch for another file in the same directory as a revert.
func priorPrePatchBackupExists(htaccess string, block []byte) bool {
	found := false
	eachPrePatchBackup(func(meta QuarantineMeta, name string, read func(string) ([]byte, error)) bool {
		if meta.OriginalPath != htaccess {
			return false
		}
		archived, err := read(strings.TrimSuffix(name, ".meta"))
		if err != nil {
			return false
		}
		var existed bool
		switch meta.RestoreAction {
		case QuarantineRestoreReplaceIfUnchanged:
			existed = true
		case QuarantineRestoreRemoveIfUnchanged:
			if len(archived) != 0 {
				return false
			}
		default:
			return false
		}
		if meta.ExpectedCurrentSHA256 == virtualPatchSHA256(patchedHtaccessContent(archived, existed, block)) {
			found = true
			return true
		}
		return false
	})
	return found
}

// validDenyName rejects file names that could break out of the quoted
// <Files "..."> argument and inject arbitrary .htaccess directives.
func validDenyName(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("empty file name")
	}
	if strings.ContainsAny(name, "\"\n\r<>\\*?[]${}") || strings.HasPrefix(strings.TrimLeft(name, " \t"), "#") {
		return fmt.Errorf("file name %q contains characters unsafe for an .htaccess directive", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("file name %q contains control characters unsafe for an .htaccess directive", name)
		}
	}
	return nil
}

func buildDenyBlock(name string, dirDeny bool) []byte {
	if dirDeny {
		return []byte(fmt.Sprintf("%s\n<FilesMatch \"^\">\nRequire all denied\n</FilesMatch>\n%s\n", vpBeginDir, vpEndDir))
	}
	return []byte(fmt.Sprintf("%s %s\n<Files \"%s\">\nRequire all denied\n</Files>\n%s %s\n",
		vpBeginFile, name, name, vpEndFile, name))
}

func isKnownBackupPluginDir(dir string) bool {
	base := strings.ToLower(filepath.Base(dir))
	switch base {
	case "ai1wm-backups", "wpvividbackups", "updraft":
		return strings.EqualFold(filepath.Base(filepath.Dir(dir)), "wp-content")
	default:
		return false
	}
}

func containsHtaccessBlock(content, block []byte) bool {
	normalized := bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n"))
	return bytes.Contains(normalized, block)
}

func ensureTrailingNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] != '\n' {
		return append(b, '\n')
	}
	return b
}

func readHtaccessState(htaccess string, parent *safepath.Dir) (htaccessState, error) {
	file, err := parent.OpenFile(filepath.Base(htaccess), os.O_RDONLY, 0)
	if errors.Is(err, syscall.ELOOP) {
		return htaccessState{}, fmt.Errorf("refusing symlinked .htaccess: %s", htaccess)
	}
	if err != nil {
		if !os.IsNotExist(err) {
			return htaccessState{}, fmt.Errorf("opening .htaccess: %w", err)
		}
		dirInfo, statErr := parent.Info()
		if statErr != nil {
			return htaccessState{}, fmt.Errorf("inspecting target directory: %w", statErr)
		}
		uid, gid, ownerErr := ownerFromInfo(dirInfo)
		return htaccessState{uid: uid, gid: gid, mode: 0644}, ownerErr
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return htaccessState{}, fmt.Errorf("stating .htaccess: %v", err)
	}
	if !openedInfo.Mode().IsRegular() {
		return htaccessState{}, fmt.Errorf("refusing non-regular .htaccess: %s", htaccess)
	}
	if openedInfo.Size() > maxVirtualPatchHtaccessSize {
		return htaccessState{}, fmt.Errorf("refusing .htaccess larger than %d bytes", maxVirtualPatchHtaccessSize)
	}
	content, err := io.ReadAll(io.LimitReader(file, maxVirtualPatchHtaccessSize+1))
	if err != nil {
		return htaccessState{}, fmt.Errorf("reading .htaccess: %v", err)
	}
	if len(content) > maxVirtualPatchHtaccessSize {
		return htaccessState{}, fmt.Errorf("refusing .htaccess larger than %d bytes", maxVirtualPatchHtaccessSize)
	}
	uid, gid, err := ownerFromInfo(openedInfo)
	if err != nil {
		return htaccessState{}, err
	}
	return htaccessState{
		content: content,
		info:    openedInfo,
		existed: true,
		uid:     uid,
		gid:     gid,
		mode:    openedInfo.Mode().Perm(),
	}, nil
}

func ownerFromInfo(info os.FileInfo) (int, int, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("cannot determine filesystem owner")
	}
	return int(st.Uid), int(st.Gid), nil
}

func writeVirtualPatchTemp(dir *safepath.Dir, content []byte, state htaccessState) (string, htaccessState, error) {
	name := ".htaccess.csm-vpatch-" + rand.Text()
	tmp, err := dir.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", htaccessState{}, fmt.Errorf("creating temporary .htaccess: %v", err)
	}
	remove := true
	var tmpInfo os.FileInfo
	defer func() {
		if remove {
			// The account can move even an open temporary file.
			if tmpInfo == nil {
				tmpInfo, _ = tmp.Stat()
			}
			current, lookupErr := dir.Stat(name)
			if tmpInfo != nil && lookupErr == nil && os.SameFile(tmpInfo, current) {
				_ = dir.Remove(name)
			}
		}
		_ = tmp.Close()
	}()
	if _, writeErr := tmp.Write(content); writeErr != nil {
		return "", htaccessState{}, fmt.Errorf("writing temporary .htaccess: %v", writeErr)
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		return "", htaccessState{}, fmt.Errorf("syncing temporary .htaccess: %v", syncErr)
	}
	if chownErr := chownFunc(tmp, state.uid, state.gid); chownErr != nil {
		return "", htaccessState{}, fmt.Errorf("setting owner on temporary .htaccess: %v", chownErr)
	}
	if chmodErr := tmp.Chmod(state.mode); chmodErr != nil {
		return "", htaccessState{}, fmt.Errorf("setting mode on temporary .htaccess: %v", chmodErr)
	}
	if syncErr := tmp.Sync(); syncErr != nil {
		return "", htaccessState{}, fmt.Errorf("syncing temporary .htaccess metadata: %v", syncErr)
	}
	tmpInfo, err = tmp.Stat()
	if err != nil {
		return "", htaccessState{}, fmt.Errorf("stating temporary .htaccess: %v", err)
	}
	if err := tmp.Close(); err != nil {
		return "", htaccessState{}, fmt.Errorf("closing temporary .htaccess: %v", err)
	}
	remove = false
	return name, htaccessState{
		content: append([]byte(nil), content...),
		info:    tmpInfo,
		existed: true,
		uid:     state.uid,
		gid:     state.gid,
		mode:    state.mode,
	}, nil
}

func htaccessStateMatches(dir *safepath.Dir, name string, state htaccessState) error {
	info, err := dir.Stat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf(".htaccess path is no longer a regular file")
	}
	file, err := dir.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return err
	}
	if state.info == nil || !os.SameFile(state.info, openedInfo) {
		return fmt.Errorf(".htaccess inode changed")
	}
	uid, gid, err := ownerFromInfo(openedInfo)
	if err != nil {
		return err
	}
	if uid != state.uid || gid != state.gid || openedInfo.Mode().Perm() != state.mode.Perm() {
		return fmt.Errorf(".htaccess ownership or mode changed")
	}
	content, err := io.ReadAll(io.LimitReader(file, maxVirtualPatchHtaccessSize+1))
	if err != nil {
		return err
	}
	if len(content) > maxVirtualPatchHtaccessSize {
		return fmt.Errorf(".htaccess content exceeds validation limit")
	}
	if !bytes.Equal(content, state.content) {
		return fmt.Errorf(".htaccess content changed")
	}
	return nil
}

func removeVirtualPatchTemp(dir *safepath.Dir, name string, state htaccessState) {
	if htaccessStateMatches(dir, name, state) == nil {
		_ = dir.Remove(name)
	}
}

// eachPrePatchBackup calls fn for every archived pre-patch backup, stopping
// when fn returns true. Reads go through an os.Root scoped to the backup
// directory, so a swapped entry cannot redirect them outside it.
func eachPrePatchBackup(fn func(meta QuarantineMeta, name string, read func(string) ([]byte, error)) bool) {
	root, err := os.OpenRoot(htaccessBackupDirRoot)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return
	}
	read := func(name string) ([]byte, error) {
		pathInfo, lstatErr := root.Lstat(name)
		if lstatErr != nil {
			return nil, lstatErr
		}
		if !pathInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("pre-patch backup entry is not a regular file")
		}
		file, openErr := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if openErr != nil {
			return nil, openErr
		}
		defer func() { _ = file.Close() }()
		info, statErr := file.Stat()
		if statErr != nil {
			return nil, statErr
		}
		if !info.Mode().IsRegular() || !os.SameFile(pathInfo, info) {
			return nil, fmt.Errorf("pre-patch backup entry changed while opening")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxVirtualPatchHtaccessSize+1))
		if readErr != nil {
			return nil, readErr
		}
		if len(data) > maxVirtualPatchHtaccessSize {
			return nil, fmt.Errorf("pre-patch backup entry exceeds %d bytes", maxVirtualPatchHtaccessSize)
		}
		currentInfo, lstatErr := root.Lstat(name)
		if lstatErr != nil || !currentInfo.Mode().IsRegular() || !os.SameFile(pathInfo, currentInfo) {
			return nil, fmt.Errorf("pre-patch backup entry changed while reading")
		}
		return data, nil
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".meta") {
			continue
		}
		metaData, readErr := read(entry.Name())
		if readErr != nil {
			continue
		}
		var meta QuarantineMeta
		if json.Unmarshal(metaData, &meta) != nil {
			continue
		}
		if fn(meta, entry.Name(), read) {
			return
		}
	}
}

// findExistingPrePatchBackup returns an archived pre-patch backup for this
// .htaccess whose stored content and expected post-patch hash both match what
// this patch would produce. Both must match, so a backup recorded for a
// different patch is never reused as this one's rollback point.
func findExistingPrePatchBackup(htaccess string, state htaccessState, patched []byte) (virtualPatchBackup, bool) {
	wantPatched := virtualPatchSHA256(patched)
	// Rolling back a file CSM created means deleting it; rolling back one it
	// appended to means restoring the original bytes. An empty .htaccess and
	// no .htaccess hold the same content, so without this the reused backup
	// could delete a file the customer owns.
	wantAction := QuarantineRestoreReplaceIfUnchanged
	if !state.existed {
		wantAction = QuarantineRestoreRemoveIfUnchanged
	}

	var found virtualPatchBackup
	ok := false
	eachPrePatchBackup(func(meta QuarantineMeta, name string, read func(string) ([]byte, error)) bool {
		if meta.OriginalPath != htaccess ||
			meta.ExpectedCurrentSHA256 != wantPatched ||
			meta.RestoreAction != wantAction ||
			meta.Owner != state.uid ||
			meta.Group != state.gid ||
			meta.Mode != state.mode.String() ||
			(state.existed && !meta.OriginalModTime.Equal(state.info.ModTime())) ||
			meta.Size != int64(len(state.content)) {
			return false
		}
		itemName := strings.TrimSuffix(name, ".meta")
		archived, readErr := read(itemName)
		if readErr != nil || !bytes.Equal(archived, state.content) {
			return false
		}
		found = virtualPatchBackup{
			itemPath: filepath.Join(htaccessBackupDirRoot, itemName),
			metaPath: filepath.Join(htaccessBackupDirRoot, name),
		}
		ok = true
		return true
	})
	return found, ok
}

// backupHtaccessBeforePatch records both the pre-patch content and the exact
// expected post-patch hash. Restore can then replace or remove .htaccess only
// while it still matches the version CSM wrote, preserving later user edits.
// The bool reports whether this call created the backup, so a failed patch
// never removes an archived copy shared with an earlier successful patch.
func backupHtaccessBeforePatch(htaccess string, state htaccessState, patched []byte) (virtualPatchBackup, bool, error) {
	if err := quarantinefs.EnsureDir(htaccessBackupDirRoot, 0750); err != nil {
		return virtualPatchBackup{}, false, fmt.Errorf("creating backup dir: %v", err)
	}
	// Reuse only an identical recovery state. Equal bytes with different
	// attributes need a new backup so restore keeps the captured metadata.
	if existing, found := findExistingPrePatchBackup(htaccess, state, patched); found {
		for _, path := range []string{existing.itemPath, existing.metaPath} {
			if err := quarantinefs.SyncFilePath(path); err != nil {
				return virtualPatchBackup{}, false, fmt.Errorf("syncing existing backup: %w", err)
			}
		}
		if err := quarantinefs.SyncDir(htaccessBackupDirRoot); err != nil {
			return virtualPatchBackup{}, false, err
		}
		return existing, false, nil
	}

	stamp := time.Now().UTC().Format("20060102T150405Z")
	pathSum := sha256.Sum256([]byte(htaccess))
	backupFile, err := os.CreateTemp(htaccessBackupDirRoot, fmt.Sprintf("%s_vpatch_%x_", stamp, pathSum[:6]))
	if err != nil {
		return virtualPatchBackup{}, false, fmt.Errorf("creating backup: %v", err)
	}
	backup := virtualPatchBackup{itemPath: backupFile.Name(), metaPath: backupFile.Name() + ".meta"}
	keep := false
	defer func() {
		_ = backupFile.Close()
		if !keep {
			backup.remove()
		}
	}()
	if state.existed {
		if _, writeErr := backupFile.Write(state.content); writeErr != nil {
			return virtualPatchBackup{}, false, fmt.Errorf("writing backup: %v", writeErr)
		}
	}
	if chmodErr := backupFile.Chmod(0640); chmodErr != nil { // #nosec G302 -- backups permit administrative group reads inside the private quarantine directory.
		return virtualPatchBackup{}, false, fmt.Errorf("setting backup mode: %v", chmodErr)
	}
	if syncErr := backupFile.Sync(); syncErr != nil {
		return virtualPatchBackup{}, false, fmt.Errorf("syncing backup: %v", syncErr)
	}
	if closeErr := backupFile.Close(); closeErr != nil {
		return virtualPatchBackup{}, false, fmt.Errorf("closing backup: %v", closeErr)
	}
	restoreAction := QuarantineRestoreReplaceIfUnchanged
	if !state.existed {
		restoreAction = QuarantineRestoreRemoveIfUnchanged
	}
	meta := QuarantineMeta{
		OriginalPath:          htaccess,
		Owner:                 state.uid,
		Group:                 state.gid,
		Mode:                  state.mode.String(),
		Size:                  int64(len(state.content)),
		QuarantineAt:          time.Now().UTC(),
		Reason:                "exposed-file virtual-patch: pre-patch .htaccess backup",
		RestoreAction:         restoreAction,
		ExpectedCurrentSHA256: virtualPatchSHA256(patched),
	}
	if state.existed {
		meta.OriginalModTime = state.info.ModTime().UTC()
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return virtualPatchBackup{}, false, fmt.Errorf("encoding backup meta: %v", err)
	}
	metaFile, err := os.OpenFile(backup.metaPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return virtualPatchBackup{}, false, fmt.Errorf("creating backup meta: %v", err)
	}
	if _, err := metaFile.Write(metaJSON); err != nil {
		_ = metaFile.Close()
		return virtualPatchBackup{}, false, fmt.Errorf("writing backup meta: %v", err)
	}
	if err := metaFile.Sync(); err != nil {
		_ = metaFile.Close()
		return virtualPatchBackup{}, false, fmt.Errorf("syncing backup meta: %v", err)
	}
	if err := metaFile.Close(); err != nil {
		return virtualPatchBackup{}, false, fmt.Errorf("closing backup meta: %v", err)
	}
	if err := quarantinefs.SyncDir(htaccessBackupDirRoot); err != nil {
		return virtualPatchBackup{}, false, fmt.Errorf("syncing backup directory: %w", err)
	}
	keep = true
	return backup, true, nil
}

func (backup virtualPatchBackup) remove() {
	if backup.metaPath != "" {
		_ = os.Remove(backup.metaPath)
	}
	if backup.itemPath != "" {
		_ = os.Remove(backup.itemPath)
	}
}

func virtualPatchSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return fmt.Sprintf("sha256:%x", sum[:])
}

func parseVirtualPatchMode(value string) (os.FileMode, error) {
	if len(value) != 10 || value[0] != '-' {
		return 0, fmt.Errorf("invalid virtual-patch mode %q", value)
	}
	perms := value[1:]
	wantChars := "rwxrwxrwx"
	bits := []os.FileMode{0400, 0200, 0100, 0040, 0020, 0010, 0004, 0002, 0001}
	var mode os.FileMode
	for i, char := range perms {
		if char == '-' {
			continue
		}
		if char != rune(wantChars[i]) {
			return 0, fmt.Errorf("invalid virtual-patch mode %q", value)
		}
		mode |= bits[i]
	}
	return mode, nil
}

// VirtualPatchExposedFindings applies (apply=true) or previews (apply=false) a
// deny rule for each virtual-patchable web_exposed_* finding, deduplicated by
// path. It returns one auto_response action finding per file.
func VirtualPatchExposedFindings(_ *config.Config, findings []alert.Finding, apply bool) []alert.Finding {
	return virtualPatchFindings(findings, apply, nil)
}

func virtualPatchFindings(findings []alert.Finding, apply bool, auto *config.Config) []alert.Finding {
	planned := make(map[string][]byte)
	var actions []alert.Finding
	seen := make(map[string]struct{})
	for i, f := range findings {
		if !isVirtualPatchableExposedCheck(f.Check) || auto != nil && f.Check == "web_exposed_sample_sql" {
			continue
		}
		path := f.FilePath
		if path == "" {
			path = extractFilePath(f.Message)
		}
		if path == "" {
			continue
		}
		if _, ok := seen[path]; ok {
			continue
		}
		deny := applyHtaccessDeny
		if auto != nil {
			allowed := func() bool {
				if skipResponse(auto, &findings[i], path, &actions) || apply && ResponseDryRun(auto) {
					// Cancellation leaves independent checks on this path eligible.
					delete(seen, path)
					return false
				}
				return true
			}
			if !allowed() {
				continue
			}
			deny = func(dir string, pinned *safepath.Dir, block []byte) (bool, error) {
				return applyHtaccessDenyWithPolicy(dir, pinned, block, allowed)
			}
		}
		seen[path] = struct{}{}

		if !apply {
			if auto != nil && !responsePreviews.mayJudge(auto, "virtual_patch_exposed", path, "", nil) {
				continue
			}
			res, diff := previewVirtualPatchExposedFile(path, planned, auto != nil)
			switch {
			case res.Error == virtualPatchAlreadyApplied:
			case res.Error != "":
				actions = append(actions, alert.Finding{
					Severity:  alert.Warning,
					Check:     "auto_response",
					Message:   fmt.Sprintf("VIRTUAL-PATCH preview failed: %s", DisplayField(path)),
					Details:   DisplayField(res.Error),
					Timestamp: time.Now(),
				})
			default:
				details := "Enable auto_response.virtual_patch_exposed_files=auto with dry_run:false, or run `csm virtual-patch --apply`, to write the deny rule."
				if f.Check == "web_exposed_sample_sql" {
					details = "Warning-only sample SQL is never enforced automatically; run `csm virtual-patch --apply` to write the deny rule."
				}
				actions = append(actions, alert.Finding{
					Severity:  alert.Warning,
					Check:     "auto_response",
					Message:   fmt.Sprintf("VIRTUAL-PATCH (preview): would deny HTTP access to %s", DisplayField(path)),
					Details:   details + "\n\n" + diff,
					Timestamp: time.Now(),
				})
			}
			continue
		}

		res := virtualPatchExposedFile(path, deny)
		switch {
		case res.Success && res.Reverted:
			actions = append(actions, alert.Finding{
				Severity: alert.Warning,
				Check:    "auto_response",
				Message:  fmt.Sprintf("%s %s", virtualPatchRevertedPrefix, DisplayField(path)),
				Details: fmt.Sprintf("%s. CSM had already denied this path; something rewrote the .htaccess and the file was downloadable until this scan. "+
					"Backup plugins own the .htaccess in their own directory and restore it on every run, so the deny belongs somewhere the plugin does not overwrite.",
					DisplayField(res.Description)),
				Timestamp: time.Now(),
			})
		case res.Success:
			actions = append(actions, alert.Finding{
				Severity:  alert.Critical,
				Check:     "auto_response",
				Message:   fmt.Sprintf("VIRTUAL-PATCH: denied HTTP access to %s", DisplayField(path)),
				Details:   DisplayField(res.Description),
				Timestamp: time.Now(),
			})
		case res.Error != "" && res.Error != virtualPatchAlreadyApplied:
			actions = append(actions, alert.Finding{
				Severity:  alert.Warning,
				Check:     "auto_response",
				Message:   fmt.Sprintf("VIRTUAL-PATCH failed: %s", DisplayField(path)),
				Details:   DisplayField(res.Error),
				Timestamp: time.Now(),
			})
		}
	}
	return actions
}

// AutoVirtualPatchExposedFiles is the scan-time entry point. It acts only when
// auto_response is enabled and the mode is "auto"; the write is gated by the
// shared auto_response dry_run flag (dry_run reports the intended denials).
func AutoVirtualPatchExposedFiles(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	if cfg == nil || !cfg.AutoResponse.Enabled || cfg.VirtualPatchMode() != config.VirtualPatchAuto {
		return nil
	}
	return virtualPatchFindings(findings, !ResponseDryRun(cfg), cfg)
}
