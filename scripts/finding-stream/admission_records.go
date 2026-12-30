package main

import (
	"net/netip"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checkpolicy"
)

// The admission ledger writes two row forms under respond.block_ip: one
// audit row for each step of an admitted attempt, which names its target by
// the ledger's typed key, and an hourly summary of its decisions, which sets
// count and names no target. A live owner's preview of a block legacy still
// applies writes an observe step too, naming its flip when it has one, or a
// refused step naming its flip when it withholds a stamped preview for
// customer standing. A range preview's steps name no flip, and its refused
// step also records collateral or unsupported containment. Their vocabularies are
// the ledger's own.

var (
	admissionKinds    = ledgerNames(func(i int) (string, bool) { k := admission.Kind(i); return k.String(), k.Valid() })
	admissionEntries  = ledgerNames(func(i int) (string, bool) { e := admission.Entry(i); return e.String(), e.Valid() })
	admissionRefusals = ledgerNames(func(i int) (string, bool) { r := admission.Reason(i); return r.String(), r.Valid() })
	// admissionPredictions are what a dry-run summary says live admission
	// would have done with the work it counts.
	admissionPredictions = ledgerNames(func(i int) (string, bool) { p := admission.Prediction(i); return p.String(), p.Valid() })
	// admissionCauses narrow an attribution refusal.
	admissionCauses = ledgerNames(func(i int) (string, bool) { c := admission.Cause(i); return c.String(), c.Valid() })
	// admissionPreviewFlips name what a summary of stamped previews counts
	// and what a live preview's step previews.
	admissionPreviewFlips = func() map[string]bool {
		names := map[string]bool{}
		for _, flip := range admission.PreviewFlips() {
			names[flip] = true
		}
		return names
	}()
)

// unknown is the fixed summary value for absent or unregistered checks.
// Every other check belongs to the daemon's authoritative registry.
var admissionChecks = func() map[string]bool {
	names := map[string]bool{"unknown": true}
	for _, name := range checkpolicy.AllCheckNames() {
		names[name] = true
	}
	return names
}()

// admissionAttemptResults are the steps an audit row records: the
// reservation, the execution, each outcome of an attempt and the retirement
// of an unknown one.
var admissionAttemptResults = map[string]bool{
	"reserved": true, "executing": true, "applied": true, "narrowed": true,
	"dry_run": true, "observe": true, "failed": true, "unknown": true, "expired_unproven": true,
}

// admissionDecisions are what a summary counts.
var admissionDecisions = map[string]bool{"queued": true, "coalesced": true, "observe": true, "refused": true, "dry_run": true}

// dryRunDecision is the summary decision that carries a prediction.
const dryRunDecision = "dry_run"

const (
	errSummary       recordError = "record: malformed admission summary"
	errAdmissionStep recordError = "record: malformed admission step"
)

// ledgerNames collects the names of a ledger enumeration, which starts at 1
// and is contiguous.
func ledgerNames(name func(int) (string, bool)) map[string]bool {
	names := map[string]bool{}
	for i := 1; ; i++ {
		s, ok := name(i)
		if !ok {
			return names
		}
		names[s] = true
	}
}

// admissionLaneReasons are the reason kinds of audit rows: the lane each
// attempt was reserved in. The expiry that follows is dropped.
func admissionLaneReasons() []struct{ prefix, kind string } {
	var out []struct{ prefix, kind string }
	for l := admission.Lane(1); l.Valid(); l++ {
		out = append(out, struct{ prefix, kind string }{l.String() + " lane, expires ", "admission_" + l.String()})
	}
	return out
}

// isAdmissionKey reports whether a respond.block_ip target is the ledger's
// typed key; the firewall writes bare addresses and networks.
func isAdmissionKey(raw string) bool {
	return strings.HasPrefix(raw, "ip:") || strings.HasPrefix(raw, "net:") || strings.HasPrefix(raw, "svc:")
}

// stepRefusal is the refusal an address step records: a live owner withheld
// a stamped preview because a customer recently logged in from its target.
// Range steps also keep the ledger reason for collateral or unavailable
// firewall support.
var (
	stepRefusal      = admission.ReasonCustomerStanding.String()
	rangeRefusal     = admission.ReasonCollateral.String()
	unsupportedRange = admission.ReasonUnsupportedContainment.String()
)

// validStepRefusal reports whether a refused step of kind may carry refusal.
func validStepRefusal(kind, refusal string) bool {
	return refusal == stepRefusal || (kind == admission.KindBlockSubnet.String() && (refusal == rangeRefusal || refusal == unsupportedRange))
}

// withheldStep reports whether r is the step of a withheld preview.
func withheldStep(r actionlog.Record) bool {
	return r.Count == 0 && r.Op == "respond.block_ip" && isAdmissionKey(r.Target) && r.Result == actionlog.Refused && validStepRefusal(r.Action, r.Error)
}

// Check the owner's stamp before anonymization drops command and recovery
// fields, replaces IDs and reduces the expiry to its lane.
func validWithheldStamp(r actionlog.Record) bool {
	if r.ActorDetail != "" || r.Account != "" || r.IncidentID != "" || r.UndoOf != "" ||
		len(r.Digests) != 0 || len(r.Command) != 0 || r.Before != nil || r.After != nil || r.Undo != "" || r.RecoveryPath != "" {
		return false
	}
	if _, err := admission.ParseActionID(r.ActionID); err != nil || !compareToken(r.FindingID, "", 8) {
		return false
	}
	_, expiry, _ := strings.Cut(r.Reason, " lane, expires ")
	at, err := time.Parse(time.RFC3339, expiry)
	return err == nil && at.UTC().Format(time.RFC3339) == expiry
}

func validWithheldOutcome(o anonAction) bool {
	return o.Result == string(actionlog.Refused) && validStepRefusal(o.Action, o.Refusal) && o.HasError &&
		o.ActorIP == "" && o.DurationNS == 0 && o.Account == "" && o.IncidentID == "" && o.UndoOf == "" &&
		o.BeforeExists == nil && o.AfterExists == nil
}

// validStepPreview: an observe step may name its flip, and a withheld
// address step always does. No flip judges a range, so a withheld range
// step names none.
func validStepPreview(action, result, preview string, hasError bool) bool {
	if action == admission.KindBlockSubnet.String() {
		return preview == "" && (result != "observe" || !hasError)
	}
	if result == string(actionlog.Refused) {
		return action == admission.KindBlockIP.String() && admissionPreviewFlips[preview]
	}
	return preview == "" || (action == admission.KindBlockIP.String() && result == "observe" && !hasError && admissionPreviewFlips[preview])
}

func validateAdmissionStep(r actionlog.Record) (parsedTarget, error) {
	if !admissionKinds[r.Action] {
		return parsedTarget{}, errUnknownAction
	}
	if r.Actor != actionlog.Daemon {
		return parsedTarget{}, errUnknownActor
	}
	if !admissionAttemptResults[string(r.Result)] && !withheldStep(r) {
		return parsedTarget{}, errUnknownResult
	}
	if r.Result == actionlog.Refused && !validWithheldStamp(r) {
		return parsedTarget{}, errAdmissionStep
	}
	if r.ActionID == "" || r.ActionVersion == 0 || r.FindingID == "" {
		return parsedTarget{}, errAdmissionStep
	}
	if !strings.HasPrefix(reasonKind(r.Reason), "admission_") {
		return parsedTarget{}, errAdmissionStep
	}
	if !validStepPreview(r.Action, string(r.Result), r.Preview, r.Error != "") {
		return parsedTarget{}, errAdmissionStep
	}
	return parseAdmissionTarget(r.Action, r.Target)
}

// parseAdmissionTarget accepts only a canonical key that fits its kind, as
// the ledger writes it; the ledger's parser refuses any other spelling.
func parseAdmissionTarget(kind, raw string) (parsedTarget, error) {
	t, err := admission.ParseTargetKey(raw, admission.Caps{IPv6: true})
	if err != nil {
		return parsedTarget{}, errTargetAddress
	}
	for k := admission.Kind(1); k.Valid(); k++ {
		if k.String() == kind && admission.ValidateKindTarget(k, t) != nil {
			return parsedTarget{}, errTargetAddress
		}
	}
	p := t.Prefix()
	if svc, ok := t.Service(); ok {
		return parsedTarget{kind: "endpoint", addr: p.Addr(), port: int(svc.Port), proto: svc.Proto.String()}, nil
	}
	if t.IsAddress() {
		return parsedTarget{kind: "ip", addr: p.Addr()}, nil
	}
	return parsedTarget{kind: "cidr", addr: p.Addr(), bits: p.Bits()}, nil
}

// validateSummary checks an hourly summary. It carries the check that asked
// in reason, the entry in actor_detail, a refusal's reason in error, a
// dry run's prediction and a stamped preview's flip, each from a closed
// form, and nothing that names a target, finding or account.
func validateSummary(r actionlog.Record) error {
	switch {
	case r.Op != "respond.block_ip":
		return errSummary
	case !admissionKinds[r.Action]:
		return errUnknownAction
	case r.Actor != actionlog.Daemon:
		return errUnknownActor
	case !admissionDecisions[string(r.Result)]:
		return errUnknownResult
	case !r.Timestamp.Equal(r.Timestamp.UTC().Truncate(time.Hour)):
		return errSummary
	case r.Target != "" || r.FindingID != "" || r.IncidentID != "" || r.ActionID != "" || r.ActionVersion != 0 ||
		r.UndoOf != "" || r.Account != "" || len(r.Command) > 0 || r.Before != nil || r.After != nil || r.Undo != "" || r.RecoveryPath != "":
		return errSummary
	case !admissionEntries[r.ActorDetail] || !checkName(r.Reason):
		return errSummary
	case (r.Result == actionlog.Refused) != admissionRefusals[r.Error], r.Result != actionlog.Refused && r.Error != "":
		return errSummary
	case (r.Result == dryRunDecision) != admissionPredictions[r.Prediction], r.Result != dryRunDecision && r.Prediction != "":
		return errSummary
	case r.Cause != "" && (r.Error != admission.ReasonAttribution.String() || !admissionCauses[r.Cause]):
		return errSummary
	case !validSummaryPreview(r.Preview, r.Action, r.ActorDetail, string(r.Result)):
		return errSummary
	}
	return nil
}

func validSummaryPreview(flip, kind, entry, decision string) bool {
	return flip == "" || (kind == admission.KindBlockIP.String() && decision != dryRunDecision && admission.PreviewFlipMatchesEntry(flip, entry))
}

// checkName accepts only the registered vocabulary and the fixed fallback.
func checkName(s string) bool { return admissionChecks[s] }

// verifySummary holds a transformed summary to the same forms, and treats
// a check that names a learned identity as a leak.
func (a *Anonymizer) verifySummary(o anonAction) bool {
	return o.Op == "respond.block_ip" && admissionKinds[o.Action] && o.Actor == string(actionlog.Daemon) &&
		admissionDecisions[o.Result] && o.Count > 0 && checkName(o.Check) && len(a.leaksIn(o.Check)) == 0 &&
		o.Timestamp.Equal(o.Timestamp.UTC().Truncate(time.Hour)) &&
		admissionEntries[o.Entry] && o.ReasonKind == "check" && o.anonTarget == anonTarget{TargetKind: "empty"} &&
		((o.Result == string(actionlog.Refused) && admissionRefusals[o.Refusal]) || (o.Result != string(actionlog.Refused) && o.Refusal == "")) &&
		((o.Result == dryRunDecision && admissionPredictions[o.Prediction]) || (o.Result != dryRunDecision && o.Prediction == "")) &&
		(o.Cause == "" || (o.Refusal == admission.ReasonAttribution.String() && admissionCauses[o.Cause])) &&
		validSummaryPreview(o.Preview, o.Action, o.Entry, o.Result) &&
		o.HasError == (o.Refusal != "") &&
		o.Account == "" && o.ActorIP == "" && o.DurationNS == 0 && o.FindingID == "" && o.IncidentID == "" &&
		o.ActionID == "" && o.ActionVersion == 0 && o.UndoOf == "" && o.BeforeExists == nil && o.AfterExists == nil
}

func admissionTargetKind(kind string) string {
	switch kind {
	case "block_subnet":
		return "cidr"
	case "block_service":
		return "endpoint"
	default:
		return "ip"
	}
}

func (a *Anonymizer) validAdmissionTarget(o anonAction) bool {
	if o.TargetKind != admissionTargetKind(o.Action) || !a.validTarget(o.anonTarget, addressTargetKinds) {
		return false
	}
	if o.TargetKind == "cidr" {
		addr, _ := netip.ParseAddr(o.Target) // validTarget checked the address.
		return o.TargetPrefix < addr.BitLen()
	}
	return true
}
