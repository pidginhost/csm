package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/health"
)

// admissionDoctorChecks renders the admission rules for a snapshot whose
// daemon owns a ledger, judged at the time the daemon read it.
func admissionDoctorChecks(a *health.AdmissionStatus, started time.Time) []DoctorCheck {
	if a == nil {
		return nil
	}
	rows := admission.DoctorChecks(a.Ledger, a.Ingress, a.CheckedAt, admissionExecuting(a))
	checks := make([]DoctorCheck, 0, len(rows))
	for _, r := range rows {
		c := DoctorCheck{Name: r.Name, Status: r.Status, Message: r.Message, Fix: r.Fix}
		switch r.Name {
		case admission.UnresolvedOutcomesRow:
			c = retirementHeldCheck(c, a)
		case admission.ResponseGapsRow:
			c = gapBeforeStartCheck(c, a, started)
		}
		checks = append(checks, c)
	}
	return warnUntilSettled(a, started, append(checks, ownerDoctorChecks(a)...))
}

// retirementHeldCheck names what keeps unknown outcomes from retiring, and
// its fix, in place of a retire time that cannot come: no firewall engine
// or a refused execution policy. Their addresses stay held either way.
func retirementHeldCheck(c DoctorCheck, a *health.AdmissionStatus) DoctorCheck {
	if a.Owner == nil || a.Ledger == nil {
		return c
	}
	closing, _ := admission.DoctorImpact(admissionExecuting(a))
	n := a.Ledger.Unresolved.Unknown
	switch a.Owner.RetirementHeldBy {
	case "engine":
		c.Message = fmt.Sprintf("%d automatic blocks have an unproven outcome and stay unresolved until the firewall engine can prove them; their addresses stay held; %s", n, closing)
		c.Fix = "enable the firewall (firewall.enabled true, mode not observe) and restart csm.service; each block then retires once it has expired and the firewall shows nothing of it"
	case "policy":
		c.Message = fmt.Sprintf("%d automatic blocks have an unproven outcome and stay unresolved while the execution policy is refused; their addresses stay held; %s", n, closing)
		c.Fix = "correct the setting the admission execution row names; each block then retires once it has expired and the firewall shows nothing of it"
	}
	return c
}

// gapBeforeStartCheck warns instead of failing for a Critical gap recorded
// before this daemon started. A flood of the hourly ceiling can withhold a
// Critical; failing on it would fail the check that follows every deploy
// or restart for an hour and roll the host back. A gap the running daemon
// records still fails, and so does every gap when the start follows the
// check: the clock stepped back, so the times cannot place the gap.
func gapBeforeStartCheck(c DoctorCheck, a *health.AdmissionStatus, started time.Time) DoctorCheck {
	if c.Status != "fail" || a.Ledger == nil || started.After(a.CheckedAt) || !a.Ledger.Notices.LastCriticalGap.Before(started) {
		return c
	}
	c.Status = "warn"
	c.Message += "; it was recorded before the daemon started at " + started.UTC().Format(time.RFC3339)
	return c
}

// warnUntilSettled lowers an executing owner's failures to warnings until
// its first turn of this process completes. The check that follows an
// upgrade runs within seconds of the start, and a failure there rolls the
// binary back to one that may refuse the ledger this one started live.
// The grace ends admissionSettleGrace after the daemon started at
// started, so an owner that never completes a turn still fails.
func warnUntilSettled(a *health.AdmissionStatus, started time.Time, checks []DoctorCheck) []DoctorCheck {
	if !admissionExecuting(a) || a.Owner.Settled || !admissionWithinSettleGrace(started, time.Now()) {
		return checks
	}
	for i := range checks {
		if checks[i].Status == "fail" {
			checks[i].Status = "warn"
			checks[i].Message += "; " + admissionUnsettled
		}
	}
	return checks
}

// admissionUnsettled ends a row whose failure is rated a warning because
// the owner has not completed a turn since the daemon started.
const admissionUnsettled = "a warning until admission completes a turn, for at most two minutes after the daemon starts"

// admissionSettleGrace is how long after the daemon starts an owner
// without a completed turn only warns: longer than the upgrade check
// waits, and two rounds of the owner's slowest retry.
const admissionSettleGrace = 2 * time.Minute

func admissionWithinSettleGrace(started, now time.Time) bool {
	elapsed := now.Sub(started)
	return !started.IsZero() && elapsed >= 0 && elapsed < admissionSettleGrace
}

// admissionExecuting says whether the snapshot's admission runs automatic
// blocks rather than previewing them.
func admissionExecuting(a *health.AdmissionStatus) bool {
	return a != nil && a.Owner != nil && a.Owner.Executing
}

// admissionClockGrace is how long a degraded clock only warns. A small
// correction, which passes by itself, is over by then.
const admissionClockGrace = 10 * time.Minute

// ownerDoctorChecks renders what only the ledger's owner knows: whether it
// runs, its clock, its turns, the ceiling's source, the legacy import and
// the inventory reads. Once admission executes, a stopped owner, a refused
// clock reading, a clock that stays degraded, a failing turn and discarded
// responses stop automatic blocks and fail.
func ownerDoctorChecks(a *health.AdmissionStatus) []DoctorCheck {
	o := a.Owner
	if o == nil {
		return nil
	}
	closing, outage := admission.DoctorImpact(o.Executing)
	keep := "keep the state database, which existing blocking still uses"
	if o.Executing {
		keep = "keep the state database"
	}
	owner := DoctorCheck{Name: "admission owner", Status: "ok", Message: closing}
	if o.Error != "" {
		owner = DoctorCheck{
			Name: "admission owner", Status: outage, Message: "the admission ledger is not running: " + o.Error + "; " + closing,
			Fix: "the daemon retries at every tick; " + keep + ", and report the error",
		}
	}
	clock := DoctorCheck{Name: "admission clock", Status: "ok", Message: closing}
	wait := time.Duration(o.ClockWaitSeconds) * time.Second
	switch {
	case o.ClockHeld:
		// Bounded, and over by itself: neither an outage nor an error.
		owner.Status, owner.Fix = "warn", "none needed: the wait is short and ends by itself"
		clock = DoctorCheck{
			Name: "admission clock", Status: "warn", Message: "the system clock is far ahead of the last saved time and not synchronised since boot; ",
			Fix: "check time synchronisation if the system clock is wrong",
		}
		if o.Executing {
			clock.Message += "automatic blocks wait up to " + wait.String() + "; " + closing
		} else {
			clock.Message += "admission starts within " + wait.String() + "; " + closing
		}
	case o.TickError != "":
		clock = DoctorCheck{
			Name: "admission clock", Status: outage, Message: "the last clock reading was refused: " + o.TickError + "; " + closing,
			Fix: "nothing is admitted until a reading succeeds; check the system clock and /proc/sys/kernel/random/boot_id",
		}
	case o.ClockDegraded:
		clock = DoctorCheck{
			Name: "admission clock", Status: "warn",
			Message: "the wall clock is behind the ledger's time or disagrees with the time since boot; wall time alone proves nothing new until they agree; ",
			Fix:     "check time synchronisation",
		}
		switch {
		case wait > 0 && o.Executing:
			clock.Message += "automatic blocks wait " + wait.String() + " more, until the system clock passes the saved time; "
		case wait > 0:
			clock.Message += "the system clock passes the saved time in " + wait.String() + "; "
		case o.Executing:
			clock.Message += "automatic blocks wait until then; "
		}
		if wait > admissionClockGrace {
			clock.Fix += "; if the system clock is right and synchronised now and ran ahead before, stop csm.service, run `csm store reset-clock` and start it again"
		}
		if lasted := time.Duration(o.ClockDegradedSeconds) * time.Second; lasted >= admissionClockGrace {
			clock.Status = outage
			clock.Message += "this has lasted " + lasted.String() + "; "
		}
		clock.Message += closing
	}
	rows := []DoctorCheck{owner, clock}
	if o.TurnError != "" {
		rows = append(rows, DoctorCheck{
			Name: "admission turns", Status: outage, Message: "the last admission turn failed: " + o.TurnError + "; " + closing,
			Fix: "the owner retries from one second, backing off to once a minute; " + keep + ", and report the error",
		})
	}
	if o.RetirementError != "" {
		rows = append(rows, DoctorCheck{
			Name: "admission retirement", Status: "warn", Message: "retiring blocks failed: " + o.RetirementError + "; " + closing,
			Fix: keep + ", and report the error. CSM retries pending removals with up to a minute of backoff. It reassesses exemptions when it next checks each range. If a damaged record hides the blocks a range replaced, CSM never retries that read. Until repaired, the damage prevents admission from starting after a restart.",
		})
	}
	if o.AuditError != "" {
		rows = append(rows, DoctorCheck{
			Name: "admission audit delivery", Status: "warn",
			Message: "audit delivery is pending: " + o.AuditError + "; " + closing,
			Fix:     "keep the state database and pending rows; repair the named storage error; delivery retries automatically and never repeats enforcement",
		})
	}
	if a.Ledger != nil && a.Ledger.Ceiling.Error == "" && a.Ledger.Ceiling.Limit > 0 {
		limit := a.Ledger.Ceiling.Limit
		c := DoctorCheck{Name: "admission ceiling", Status: "ok", Message: fmt.Sprintf("%d automatic responses per hour (%s)", limit, o.CeilingSource) + "; " + closing}
		switch {
		case o.CeilingSource == config.CeilingClamped:
			c.Status = "warn"
			c.Message = fmt.Sprintf("auto_response.max_blocks_per_hour exceeds the largest ceiling the ledger accepts; it uses %d", limit) + "; " + closing
			c.Fix = fmt.Sprintf("set auto_response.max_blocks_per_hour to at most %d", admission.MaxCeiling)
		case limit == 1:
			c.Status = "warn"
			c.Message = "a ceiling of 1 runs only the reserved lane: only direct compromise and corroborated responses can be served; " + closing
			c.Fix = "raise auto_response.max_blocks_per_hour, or remove it to use the default"
		case o.CeilingSource == config.CeilingConfigured && limit < config.DefaultAdmissionCeiling:
			c.Status = "warn"
			c.Message = fmt.Sprintf("auto_response.max_blocks_per_hour sets the ceiling to %d, below the default of %d", limit, config.DefaultAdmissionCeiling) + "; " + closing
			c.Fix = fmt.Sprintf("remove auto_response.max_blocks_per_hour to use the default ceiling; scan-driven blocks then keep their default budget of %d an hour", config.DefaultMaxBlocksPerHour)
		}
		rows = append(rows, c)
	}
	if imp := o.Import; imp != nil {
		c := DoctorCheck{Name: "admission legacy import", Status: "ok", Message: "the legacy hourly count held no blocks of the last hour; " + closing}
		switch {
		case imp.Error != "":
			c.Status = "warn"
			c.Message = "the legacy hourly count could not be read (" + imp.Error + "); the ledger started without saved credit; " + closing
			c.Fix = "none needed: credit refills at the ceiling's rate"
		case imp.Units > 0:
			c.Message = fmt.Sprintf("%d blocks imported from the legacy hourly count; they count at least until %s", imp.Units, imp.At.Add(admission.CeilingWindow).UTC().Format(time.RFC3339)) + "; " + closing
		}
		rows = append(rows, c)
	}
	if o.InventoryError != "" {
		rows = append(rows, DoctorCheck{
			Name: "admission inventory", Status: "warn", Message: "the last hosting inventory read failed: " + o.InventoryError + "; " + closing,
			Fix: "admission keeps the previous accounts; check the account registry and home directories",
		})
	}
	if o.ExecutionHeld != "" {
		fix := "admission probes the firewall from one second, backing off to once a minute, and keeps uncertain actions held; an apply fault clears when the next batch applies; check the firewall rows and the storage under the state directory"
		if o.ExecutionHeldBy == "policy" {
			fix = "correct the setting the message names; held block work waits until the daemon installs a valid policy"
		}
		rows = append(rows, DoctorCheck{
			Name: "admission execution", Status: outage, Message: "automatic blocks are held: " + o.ExecutionHeld + "; " + closing,
			Fix: fix,
		})
	}
	if o.DamageError != "" {
		rows = append(rows, DoctorCheck{
			Name: "admission ledger damage", Status: outage, Message: "responses naming a damaged ledger record are discarded: " + o.DamageError + "; " + closing,
			Fix: "restart csm.service so opening the ledger proves every record; " + keep + ", and report the damage",
		})
	}
	if o.Set != nil || o.SetError != "" || o.PreviewRotationsLastHour > 0 {
		rows = append(rows, setDoctorCheck(o, closing))
	}
	return append(rows, dryRunDoctorChecks(o.DryRun)...)
}

// setDoctorCheck shows the temporary set the owner's last turn budgeted
// block work by: the partitions of the automatic slots, the
// entries admission never evicts with their drain time and the previews
// of the last hour that took a lower-priority block's slot. It warns as
// the forecast's model does, when the turn could not read the set and
// when a preview of the last hour rotated an equal-priority block out.
func setDoctorCheck(o *health.AdmissionOwner, closing string) DoctorCheck {
	if o.Set == nil {
		message := "the temporary set has no current snapshot"
		if o.SetError != "" {
			message = "the temporary set could not be read: " + o.SetError
		}
		return DoctorCheck{Name: "admission set", Status: "warn",
			Message: message + "; block work has no slot budget until a turn reads it" +
				replacedNote(o.PreviewReplacementsLastHour, "previews") + rotatedNote(o.PreviewRotationsLastHour, "previews") + "; " + closing,
			Fix: "the owner reads the set again at its next turn; check the firewall engine and the blocked sets"}
	}
	s := o.Set
	of := fmt.Sprintf("of %d", s.Limit)
	if s.Unlimited {
		of = "of an unlimited set"
	}
	c := DoctorCheck{Name: "admission set", Status: "ok", Message: fmt.Sprintf("automatic blocks use %d of %d general and %d of %d reserved temporary slots %s",
		s.General.Used, s.General.Size, s.Reserved.Used, s.Reserved.Size, of) + setOccupants(s.Unclaimed, s.Imported, s.DrainSeconds) +
		replacedNote(o.PreviewReplacementsLastHour, "previews")}
	warnings, note := setWarnings(s.Unlimited, s.Capacity, s.DrainSeconds, s.General, s.Reserved)
	c.Message += note
	if n := o.PreviewRotationsLastHour; n > 0 {
		warnings = append(warnings, rotatedWarning(n, "previews"))
	}
	if len(warnings) > 0 {
		c.Status, c.Message = "warn", c.Message+"; "+strings.Join(warnings, "; ")
		c.Fix = "block work waits for a free slot unless it outranks an automatic block it may replace or a new attack may rotate out an equal-priority block held for 30 minutes; inspect existing blocks and their expiries, and review firewall.deny_temp_ip_limit"
	}
	c.Message += "; " + closing
	return c
}

// replacedNote names the replacements of lower-priority automatic blocks
// in the last hour, which are admissions, not waits; empty without any.
func replacedNote(n uint64, what string) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("; in the last hour %d %s would have replaced lower-priority automatic blocks", n, what)
}

// rotatedNote names the rotations of equal-priority automatic blocks in
// the last hour; empty without any.
func rotatedNote(n uint64, what string) string {
	if n == 0 {
		return ""
	}
	return "; " + rotatedWarning(n, what)
}

// rotatedWarning says that n of what in the last hour would have rotated
// an equal-priority automatic block out: the set is too small for the
// attack.
func rotatedWarning(n uint64, what string) string {
	return fmt.Sprintf("in the last hour %d %s would have rotated out an equal-priority automatic block held for at least 30 minutes; the set is too small for the attack", n, what)
}

// sharesNote names how many scopes share each partition and the fewest
// slots each is due; empty without a scope.
func sharesNote(s health.AdmissionDryRunShares) string {
	var parts []string
	for _, p := range []struct {
		name  string
		share health.AdmissionDryRunShare
	}{{"general", s.General}, {"reserved", s.Reserved}} {
		if p.share.Scopes > 0 {
			parts = append(parts, fmt.Sprintf("%s slots shared by scopes: %d, at least %d each", p.name, p.share.Scopes, p.share.Share))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "; " + strings.Join(parts, "; ")
}

// setOccupants describes the entries automatic admission never evicts and
// the legacy automatic blocks with their drain time; empty without either.
func setOccupants(unclaimed, imported int, drainSeconds int64) string {
	if unclaimed == 0 && imported == 0 {
		return ""
	}
	s := fmt.Sprintf("; %d entries automatic admission never evicts and %d legacy automatic blocks", unclaimed, imported)
	if drainSeconds < 0 {
		return s + " have an unknown drain time"
	}
	return s + fmt.Sprintf(" have an estimated drain time of %s", time.Duration(drainSeconds)*time.Second)
}

// setWarnings are the warnings of a set as automatic admission divides it:
// an unknown drain, the modelled capacity of an unlimited set, a set the
// entries admission never evicts fill and no free automatic slot. note
// explains a set where only the reserve has room.
func setWarnings(unlimited bool, capacity int, drainSeconds int64, general, reserved health.AdmissionDryRunPartition) (warnings []string, note string) {
	if drainSeconds < 0 {
		warnings = append(warnings, "a remaining kernel expiry is unavailable; inspect the affected blocks")
	}
	if unlimited {
		warnings = append(warnings, fmt.Sprintf("the temporary set is unlimited for operator blocks; automatic admission is modelled at %d slots", capacity))
	}
	if general.Size+reserved.Size == 0 {
		warnings = append(warnings, "entries automatic admission never evicts fill the set; review these blocks or wait for expiry")
	}
	if general.Free+reserved.Free == 0 && general.Size+reserved.Size > 0 {
		warnings = append(warnings, "the temporary set has no free automatic slot; review existing blocks or wait for expiry")
	}
	if general.Free == 0 && reserved.Free > 0 {
		note = "; only direct or corroborated work has a set slot; general work waits for more capacity"
	}
	return warnings, note
}

// dryRunDoctorChecks renders the dry-run forecast of an owner that runs
// blocks. A dry run alone is not a failure, and a prediction is
// never a block: a held forecast, model limits, modelled waits and lost or
// stale examples warn. Real safety state keeps its own rows.
func dryRunDoctorChecks(d *health.AdmissionDryRun) []DoctorCheck {
	if d == nil {
		return nil
	}
	session := "no forecast session has started"
	if d.SessionID != nil && d.Since != nil && d.ResetReason != nil {
		session = fmt.Sprintf("forecast session %s, started %s (%s)", *d.SessionID, d.Since.UTC().Format(time.RFC3339), *d.ResetReason)
	}
	run := DoctorCheck{Name: "admission dry run", Status: "ok",
		Message: fmt.Sprintf("dry run: %s; it models %s capacity for %s only; predictions are forecasts, not blocks",
			session, strings.ReplaceAll(d.PredictionScope, "_", " "), strings.Join(d.ModelledKinds, ", "))}
	if !d.Active {
		run.Message = "dry run is off; " + session + "; nothing is forecast"
	}
	if d.ForecastError != nil {
		run.Status = "warn"
		run.Message += "; forecasting is held: " + *d.ForecastError
		if d.LastErrorAt != nil {
			run.Message += " since " + d.LastErrorAt.UTC().Format(time.RFC3339)
		}
		run.Fix = "the owner retries at its next turn; check the firewall engine, the admission clock, the state database or the configuration the code names"
	}
	rows := []DoctorCheck{run}
	if d.Active {
		if d.Occupancy != nil && d.Ceiling != nil {
			rows = append(rows, dryRunCapacityCheck(d))
		} else if warnings := dryRunRecentWarnings(d); len(warnings) > 0 {
			// A snapshot failure loses current capacity, not the session's
			// committed predictions inside the diagnostic window.
			rows = append(rows, DoctorCheck{Name: "admission dry-run capacity", Status: "warn",
				Message: "forecast capacity has no current snapshot" + replacedNote(d.LastHour["capacity_evict"], "forecast blocks") + "; " + strings.Join(warnings, "; "),
				Fix:     "check the firewall engine and the blocked sets; inspect existing blocks and their expiries, then review auto_response.max_blocks_per_hour and firewall.deny_temp_ip_limit before going live"})
		}
	}
	examples := DoctorCheck{Name: "admission dry-run examples", Status: "ok", Message: "no forecast examples or summaries were lost"}
	var problems []string
	if d.ExamplesLost > 0 || d.RecordErrors > 0 {
		problems = append(problems, fmt.Sprintf("%d examples lost, %d failed example writes or maintenance steps", d.ExamplesLost, d.RecordErrors))
	}
	if d.SummariesLost > 0 {
		problems = append(problems, fmt.Sprintf("%d summaries lost", d.SummariesLost))
	}
	if d.ExamplesStale {
		problems = append(problems, "examples of earlier sessions wait for a purge")
	}
	if len(problems) > 0 {
		examples.Status, examples.Message = "warn", strings.Join(problems, "; ")
		examples.Fix = "examples are previews only; check that the state database is writable, and expect the purge to resume on its own"
	}
	if d.ComparisonIncomplete {
		examples.Message += "; examples and comparison counts are incomplete after a restart or a loss"
	}
	return append(rows, examples)
}

// dryRunCapacityCheck compares real and predicted temporary capacity, the
// modelled partitions of the automatic slots and the modelled ceiling,
// names modelled replacements, and warns on model limits and modelled
// waits.
func dryRunCapacityCheck(d *health.AdmissionDryRun) DoctorCheck {
	occ, ceil := d.Occupancy, d.Ceiling
	limit := fmt.Sprintf("of %d", occ.Limit)
	if occ.Unlimited {
		limit = "of an unlimited set"
	}
	c := DoctorCheck{Name: "admission dry-run capacity", Status: "ok", Message: fmt.Sprintf(
		"%d real temporary elements, %d %s predicted with %d forecast blocks; automatic blocks use %d of %d general and %d of %d reserved slots; the modelled ceiling has %d general and %d reserved units left",
		occ.Actual, occ.Predicted, limit, occ.ShadowOnly, occ.General.Used, occ.General.Size, occ.Reserved.Used, occ.Reserved.Size, ceil.GeneralBudget, ceil.ReservedBudget)}
	c.Message += setOccupants(occ.Unclaimed, occ.Imported, occ.DrainSeconds)
	if occ.Replaced > 0 {
		c.Message += fmt.Sprintf("; legacy automatic blocks the forecast counts as replaced: %d", occ.Replaced)
	}
	c.Message += replacedNote(d.LastHour["capacity_evict"], "forecast blocks") + sharesNote(occ.Shares)
	warnings, note := setWarnings(occ.Unlimited, occ.Capacity, occ.DrainSeconds, occ.General, occ.Reserved)
	c.Message += note
	if occ.Limited {
		warnings = append(warnings, "the forecast models no more active blocks")
	}
	warnings = append(warnings, dryRunRecentWarnings(d)...)
	if len(warnings) > 0 {
		c.Status, c.Message = "warn", c.Message+"; "+strings.Join(warnings, "; ")
		c.Fix = "a forecast wait is a model result, not a block; inspect existing blocks and their expiries, then review auto_response.max_blocks_per_hour and firewall.deny_temp_ip_limit before going live"
		if occ.Unclaimed > 0 || occ.Imported > 0 {
			c.Fix += "; the drain estimate can change with renewals or new blocks; a missing kernel expiry needs operator review"
		}
	}
	return c
}

// dryRunRecentWarnings needs only committed predictions, so losing the
// current set snapshot cannot clear recent pressure on capacity.
func dryRunRecentWarnings(d *health.AdmissionDryRun) (warnings []string) {
	if n := d.LastHour["capacity_rotate"]; n > 0 {
		warnings = append(warnings, rotatedWarning(n, "forecast blocks"))
	}
	var waits []string
	for _, name := range []string{"ceiling", "range_share", "set_full", "equal_tier_wait", "pending_recovery", "forecast_limited"} {
		if n := d.LastHour[name]; n > 0 {
			waits = append(waits, fmt.Sprintf("%d %s", n, name))
		}
	}
	if len(waits) > 0 {
		warnings = append(warnings, "in the last hour live admission would have waited: "+strings.Join(waits, ", "))
	}
	return warnings
}
