package checks

import (
	"errors"
	"fmt"

	"github.com/pidginhost/csm/internal/actionlog"
)

type cleanAction struct{ rec actionlog.Record }

func newCleanAction(path string) *cleanAction {
	return &cleanAction{rec: actionlog.Record{Op: "respond.clean_file", Target: path, Before: actionlog.Metadata(path), Result: actionlog.Refused}}
}

func (a *cleanAction) capture(target *cleanTarget, data []byte) {
	a.rec.Target = target.Path
	a.rec.Before = actionlog.ContentState(target.Info, data)
}

func (a *cleanAction) replace(target *cleanTarget, content []byte, backupPath string) error {
	a.rec.Result = actionlog.Failed
	a.rec.RecoveryPath = backupPath
	return a.replacementOutcome(target, content, writeCleanedFileAtomic(target, content))
}

func (a *cleanAction) replacementOutcome(target *cleanTarget, content []byte, err error) error {
	// Rename can succeed even when the following directory sync fails. The
	// record must still describe the installed bytes and retained recovery copy.
	if target.installed {
		a.rec.Result = actionlog.Applied
		a.rec.After = actionlog.ContentState(target.replacementInfo, content)
		if a.rec.Before != nil {
			rememberRemovedFile(target.Path, a.rec.Before.Digest, a.rec.Before.Size, "clean")
		}
		if err != nil {
			err = fmt.Errorf("%w; recovery backup retained", err)
		}
	} else if errors.Is(err, errFileResponseRefused) {
		a.rec.Result = actionlog.Refused
	}
	return err
}

func (a *cleanAction) finish(message string) {
	a.rec.Error = message
	if a.rec.After == nil {
		a.rec.After = actionlog.Metadata(a.rec.Target)
	}
	actionlog.Write(a.rec)
}
