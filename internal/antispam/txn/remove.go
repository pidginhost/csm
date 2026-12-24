package txn

import (
	"context"
	"errors"
	"strings"

	"github.com/pidginhost/csm/internal/antispam"
)

// Remove takes out CSM's integration: Exim first, then
// CSM's rspamd files, then the record. Foreign local.d files stay. A stopped
// service is not reloaded, and the scan socket is not needed. Postfix mail
// never passes through Exim, so there it removes rspamd files only, and it
// puts back the operator files CSM took over: rspamd enforces there, and
// its built-in actions and greylisting would change the host's mail flow.
func (h *Host) Remove() antispam.Result {
	return h.remove(false)
}

// Uninstall removes the integration like Remove, and on cPanel also puts back
// the operator files CSM took over: no CSM remains to warn about a kept copy.
func (h Host) Uninstall() antispam.Result {
	// Restoring private copies needs pinned writes and rollback on both
	// stacks. Keep that choice local to this transaction.
	h.replace = replacePinnedFile
	return h.remove(true)
}

// removalBlocked is blocking for an operator waiting on a removal: the codes
// alone do not say what to fix. The details name only CSM's own target paths.
func removalBlocked(problems []antispam.Problem) error {
	var reasons []string
	for _, p := range problems {
		if p.Severity == antispam.Warning {
			continue
		}
		reason := p.Detail
		if p.Code == antispam.CodePlatform {
			reason += "; make sure Postfix is running and Exim is not, then try again"
		}
		reasons = append(reasons, reason)
	}
	if len(reasons) == 0 {
		return nil
	}
	return errors.New(strings.Join(reasons, "; "))
}

func (h *Host) remove(restoreAll bool) antispam.Result {
	t := h.begin()
	defer t.cancel()
	t.rspamdProbe = func(ctx context.Context) error {
		if r := t.cmd(ctx, commandLimit, "systemctl", "is-active", antispam.RspamdUnit); r.Err != nil {
			return errors.New("rspamd is not active after reload")
		}
		return nil
	}
	// A remove request carries no socket, so rollback checks rspamd the same way.
	t.rspamdRollbackProbe = t.rspamdProbe
	stack := h.stack()
	exim := stack != antispam.StackPostfix
	targets := h.targets()
	if err := removalBlocked(antispam.CheckRemoval(stack, targets)); err != nil {
		return failed(StepPreconditions, err)
	}
	changes, err := plan(targets, nil)
	if err != nil {
		return failed(StepPreconditions, err)
	}
	if !exim || restoreAll {
		if err = t.restoreCopies(changes, func(string) bool { return true }); err != nil {
			return failed(StepPreconditions, err)
		}
	}
	rspamdChanges, eximChanges, roundcubeChanges := split(changes)
	if _, _, err = t.readRecord(); err != nil {
		return failed(StepRecord, err)
	}
	// A record, complete or not, means an earlier transaction may have
	// changed files without a confirmed reload.
	rebuildExim := false
	if exim {
		conf, readErr := readFile(h.path(antispam.GeneratedEximConfPath))
		generated := readErr == nil && conf.exists && !strings.Contains(conf.content, antispam.MarkerBegin) && !strings.Contains(conf.content, antispam.MarkerEnd)
		rebuildExim = len(eximChanges) > 0 || t.record.exists || !generated
	}
	reloadRspamd := len(rspamdChanges) > 0 || t.record.exists
	if !rebuildExim && !reloadRspamd && len(roundcubeChanges) == 0 {
		return antispam.Result{OK: true}
	}
	if exim {
		// A broken generated configuration must not prevent removing its hooks:
		// without listener settings the probe after reload checks activity only.
		opts, _ := t.eximSettings(t.fwd)
		t.rememberEximBlocks(targets, opts)
		if t.eximActive, err = t.serviceActive(t.fwd, antispam.EximUnit); err != nil {
			return failed(StepPreconditions, err)
		}
		if t.eximActive {
			_ = t.listenerGreeting(opts)
		}
	}
	if t.rspamdActive, err = t.serviceActive(t.fwd, antispam.RspamdUnit); err != nil {
		return failed(StepPreconditions, err)
	}

	if err := t.writeRecord(""); err != nil {
		return t.fail(StepRecord, err)
	}
	if rebuildExim {
		verify := func(conf, _, _ string) error {
			if strings.Contains(conf, antispam.MarkerBegin) || strings.Contains(conf, antispam.MarkerEnd) {
				return errors.New("the generated configuration still holds CSM blocks")
			}
			return nil
		}
		if step, err := t.exim(eximChanges, false, verify); err != nil {
			return t.fail(step, err)
		}
	}
	if reloadRspamd {
		for _, c := range rspamdChanges {
			if err := t.write(c); err != nil {
				return t.fail(StepRspamdFiles, err)
			}
		}
		if t.rspamdActive {
			if err := t.checkRspamd(t.fwd, nil); err != nil {
				return t.fail(StepRspamdCheck, err)
			}
			if err := t.reloadRspamd(t.fwd, t.rspamdProbe); err != nil {
				return t.fail(StepRspamdReload, err)
			}
		}
	}
	roundcube, rcErr := t.roundcube(roundcubeChanges)
	if rcErr != nil {
		return t.fail(StepRoundcube, rcErr)
	}
	if err := t.consumeRestored(); err != nil {
		return t.fail(StepComplete, err)
	}
	if err := t.removeRecord(); err != nil {
		return t.fail(StepComplete, err)
	}
	return antispam.Result{OK: true, Roundcube: roundcube}
}
