package checks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/safepath"
)

// errConfigUnchanged tells rewriteAccountConfigFile that the file already has
// the wanted content: nothing is backed up or written.
var errConfigUnchanged = errors.New("configuration file already as wanted")

// accountConfigRewrite is what rewriteAccountConfigFile read and wrote.
type accountConfigRewrite struct {
	resolved, backupPath string
	original, content    []byte
	info                 os.FileInfo
	openErr              error
	unchanged            bool
}

// rewriteAccountConfigFile replaces a per-directory configuration file
// (.htaccess, .user.ini) inside an account tree. rewrite gets the resolved
// path and the current bytes and returns the new bytes and the backup
// reason; any other error refuses the change.
func (s SiteTarget) rewriteAccountConfigFile(path string, expected os.FileInfo, rewrite func(resolved string, original []byte) ([]byte, string, error)) (rw accountConfigRewrite, result RemediationResult) {
	audit := newCleanAction(path)
	defer func() {
		if !result.suppressed {
			audit.finish(result.Error)
		}
	}()
	resolved, info, pin, err := s.resolve(path, effectiveFixRoots(fixHtaccessAllowedRoots))
	if err != nil {
		rw.openErr = err
		return rw, RemediationResult{Refused: errors.Is(fileResponseSourceError(err), errFileResponseRefused), Error: err.Error()}
	}
	defer pin.close()
	if resolved != path {
		return rw, RemediationResult{Refused: true, Error: "refusing an aliased configuration file"}
	}
	rw.resolved = resolved

	target, err := pin.open(resolved, info)
	if err != nil {
		rw.openErr = err
		return rw, RemediationResult{Refused: errors.Is(fileResponseSourceError(err), errFileResponseRefused), Error: fmt.Sprintf("cannot open: %v", err)}
	}
	defer target.Close()
	if !target.OwnerKnown || target.Info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return rw, RemediationResult{Refused: true, Error: "configuration file has ineligible ownership or mode"}
	}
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
	if errors.Is(err, errFileResponseSuppressed) {
		return rw, RemediationResult{suppressed: true}
	}
	if errors.Is(err, errConfigUnchanged) {
		rw.content, rw.unchanged = original, true
		return rw, RemediationResult{Success: true}
	}
	if err != nil {
		refused := errors.Is(err, errFileResponseRefused)
		if !refused {
			audit.rec.Result = actionlog.Failed
		}
		return rw, RemediationResult{Refused: refused, Error: err.Error()}
	}
	rw.content = content
	if s.operator && pin.readOnly(resolved) {
		return rw, pin.readOnlyRefusal()
	}

	rw.backupPath = newQuarantinePath(htaccessBackupDirRoot, resolved)
	meta := quarantineMetadata(resolved, target.Info, reason)
	meta.Site = pin.binding()
	audit.rec.Result = actionlog.Failed
	audit.rec.Reason = meta.Reason
	if err := storeQuarantineBackup(rw.backupPath, original, meta, 0640); err != nil {
		return rw, RemediationResult{Error: fmt.Sprintf("writing durable backup: %v", err)}
	}
	replacement := pinnedReplacement{target: target, root: filepath.Dir(resolved), original: original, cleaned: content}
	audit.rec.RecoveryPath = rw.backupPath
	if err := audit.replacementOutcome(target, content, replacement.installIn(target.Dir)); err != nil {
		// An operator's refusal promises that no copy was kept.
		return rw, RemediationResult{
			Refused: !s.operator && errors.Is(err, errFileResponseRefused),
			outside: causedOutside(err),
			Error:   fmt.Sprintf("atomic replace: %v", err),
		}
	}
	return rw, RemediationResult{Success: true}
}

// openAccountConfig pins the parent before opening the tenant-controlled name.
// A parent swap cannot redirect a scan and a special file cannot block it.
func openAccountConfig(path string) (*os.File, error) {
	if _, production := osFS.(realOS); !production {
		return osFS.Open(path)
	}
	dir, err := safepath.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return dir.OpenFile(filepath.Base(path), os.O_RDONLY, 0)
}
