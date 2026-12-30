package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
)

// handleActionShow returns one admitted candidate and its attempts from
// the admission owner, or one change from the firewall journal.
func (c *ControlListener) handleActionShow(argsRaw json.RawMessage) (result any, err error) {
	var args control.ActionShowArgs
	defer func() { recordActionShow(args.ID, err) }()
	if len(argsRaw) > 0 {
		if err = json.Unmarshal(argsRaw, &args); err != nil {
			return nil, err
		}
	}
	args.ID = strings.TrimSpace(args.ID)
	if args.ID == "" {
		return nil, errors.New("show needs the action ID")
	}
	if admissionID(args.ID) {
		if c.d == nil || c.d.admission == nil {
			return nil, errors.New("admission is not running")
		}
		return c.d.admission.Action(args.ID)
	}
	if c.d == nil {
		return nil, firewall.ErrJournalUnavailable
	}
	rec, err := c.d.fwJournal.record(args.ID)
	if errors.Is(err, firewall.ErrActionMissing) {
		return nil, fmt.Errorf("the firewall journal has no action %q; it was never recorded or its history was trimmed", args.ID)
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// admissionID reports whether ref names a ledger record.
func admissionID(ref string) bool {
	_, candidate := admission.ParseCandidateID(ref)
	_, action := admission.ParseActionID(ref)
	return candidate == nil || action == nil
}

// handleActionUndo undoes one recorded firewall change.
func (c *ControlListener) handleActionUndo(argsRaw json.RawMessage) (any, error) {
	var args control.ActionUndoArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	id := strings.TrimSpace(args.ID)
	switch {
	case id == "":
		return nil, errors.New("undo needs the action ID")
	case admissionID(id):
		return nil, fmt.Errorf("%s is an automatic response; release its address with csm firewall remove", id)
	}
	var undo firewall.JournalRecord
	res, err := c.runOperatorAction("undo", id, func(a *blockop.Action) (res blockop.Result, err error) {
		undo, res, err = a.UndoChange(id)
		return res, err
	})
	if err != nil {
		return nil, err
	}
	return control.FirewallAckResult{Message: fmt.Sprintf("Undid %s: %s", id, undoText(undo)) + blockSuffix(res)}, nil
}

// undoText says what an undo did and how to take it back.
func undoText(undo firewall.JournalRecord) string {
	req := undo.Request
	text := map[string]string{
		"block": "%s is blocked again", "unblock": "%s is no longer blocked",
		"allow": "%s is allowed again", "temp_allow": "%s is allowed again", "remove_allow": "%s is no longer allowed",
		"block_subnet": "%s is blocked again", "unblock_subnet": "%s is no longer blocked",
		"configure_port_allow": "the allow for %s is saved again; takes effect after csm firewall restart",
		"remove_port_allow":    "the allow for %s is removed; takes effect after csm firewall restart",
	}[req.Operation]
	if req.Operation == "remove_allow" && slices.ContainsFunc(undo.After.Allowed, func(row firewall.AllowedEntry) bool {
		return row.ExpiresAt.IsZero() || row.ExpiresAt.After(undo.UpdatedAt)
	}) {
		text = "one allow was removed, but %s is still allowed"
	}
	if req.Operation == "unblock_subnet" && len(undo.After.BlockedNet) > 0 {
		text = "one block on %s was removed"
	}
	text = fmt.Sprintf(text, req.Target)
	ttl := req.TTL
	if undo.AppliedTTL != nil {
		ttl = *undo.AppliedTTL
	}
	if ttl > 0 {
		text += fmt.Sprintf(" for %s", ttl.Round(time.Second))
	}
	for _, row := range undo.After.Blocked {
		if row.IP != req.Target {
			text += fmt.Sprintf(", and the block of %s it had replaced is back", row.IP)
		}
	}
	for _, ip := range undo.ReleasedAddresses() {
		if ip != req.Target {
			text += fmt.Sprintf(", and %s is no longer blocked", ip)
		}
	}
	return text + fmt.Sprintf(". This undo is action %s", req.ID)
}

// Reads are operator operations too. Keep their audit outside the
// owner and its outbox so an audit outage cannot disable a diagnostic read.
func recordActionShow(ref string, err error) {
	record := actionlog.Record{
		Op: "respond.block_ip", Action: "show", Actor: actionlog.CLI,
		ActorDetail: "csm action show", Target: ref, Result: "read",
	}
	if err != nil {
		record.Result, record.Error = actionlog.Failed, err.Error()
	}
	actionlog.Write(record)
}
