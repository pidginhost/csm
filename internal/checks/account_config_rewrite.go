package checks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/csm/internal/actionlog"
)

// errConfigUnchanged tells rewriteAccountConfigFile that the file already has
// the wanted content: nothing is backed up or written.
var errConfigUnchanged = errors.New("configuration file already as wanted")

// accountConfigRewrite is what rewriteAccountConfigFile read and wrote.
type accountConfigRewrite struct {
	resolved, backupPath string
	original, content    []byte
	info                 os.FileInfo
	unchanged            bool
}

// rewriteAccountConfigFile replaces a per-directory configuration file
// (.htaccess, .user.ini) inside an account tree. rewrite gets the resolved
// path and the current bytes and returns the new bytes and the backup
// reason; any other error refuses the change.
func rewriteAccountConfigFile(path string, expected os.FileInfo, rewrite func(resolved string, original []byte) ([]byte, string, error)) (rw accountConfigRewrite, result RemediationResult) {
	audit := newCleanAction(path)
	defer func() { audit.finish(result.Error) }()
	resolved, info, err := resolveExistingFixPath(path, effectiveFixRoots(fixHtaccessAllowedRoots))
	if err != nil {
		return rw, RemediationResult{Refused: errors.Is(fileResponseSourceError(err), errFileResponseRefused), Error: err.Error()}
	}
	rw.resolved = resolved

	// The account owner controls this directory and we run as root, so the
	// file is pinned by inode and replaced through a random O_EXCL name under
	// the pinned parent fd. A guessable staging name would let the owner
	// plant a symlink there and have the new bytes written anywhere.
	target, err := openFixTarget(resolved, info)
	if err != nil {
		return rw, RemediationResult{Refused: errors.Is(fileResponseSourceError(err), errFileResponseRefused), Error: fmt.Sprintf("cannot open: %v", err)}
	}
	defer target.Close()
	rw.info = target.Info
	if expected != nil && (!sameFileIdentity(expected, target.Info) || !sameContentShape(expected, target.Info)) {
		return rw, RemediationResult{Refused: true, Error: "file changed before automatic cleaning"}
	}

	audit.rec.Result = actionlog.Failed
	original, ok, err := readHtaccessFileBounded(target.File)
	if err != nil {
		return rw, RemediationResult{Error: fmt.Sprintf("cannot read: %v", err)}
	}
	if !ok {
		audit.rec.Result = actionlog.Refused
		return rw, RemediationResult{Refused: true, Error: filepath.Base(resolved) + " too large to clean automatically"}
	}
	rw.original = original

	audit.capture(target, original)
	audit.rec.Result = actionlog.Refused
	content, reason, err := rewrite(resolved, original)
	if errors.Is(err, errConfigUnchanged) {
		rw.content, rw.unchanged = original, true
		return rw, RemediationResult{Success: true}
	}
	if err != nil {
		return rw, RemediationResult{Refused: true, Error: err.Error()}
	}
	rw.content = content

	rw.backupPath = newQuarantinePath(htaccessBackupDirRoot, resolved)
	meta := quarantineMetadata(resolved, target.Info, reason)
	audit.rec.Result = actionlog.Failed
	audit.rec.Reason = meta.Reason
	if err := storeQuarantineBackup(rw.backupPath, original, meta, 0640); err != nil {
		return rw, RemediationResult{Error: fmt.Sprintf("writing durable backup: %v", err)}
	}
	if err := audit.replace(target, content, rw.backupPath); err != nil {
		return rw, RemediationResult{Refused: errors.Is(err, errFileResponseRefused), Error: fmt.Sprintf("atomic replace: %v", err)}
	}
	return rw, RemediationResult{Success: true}
}
