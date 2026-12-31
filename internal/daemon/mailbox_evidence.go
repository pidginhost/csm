package daemon

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// --- Mailbox compromise evidence ----------------------------------------
//
// A stolen mailbox shows itself through several weak signs, each of which
// an honest owner also produces now and then: a login from abroad, a large
// mailing, a forward to a private address. Reporting each one separately
// floods a busy server's operators. Instead each sign is evidence in the
// mailbox's ledger, reported only in the daily summary, and the mailbox is
// suspended, with one urgent finding, once the evidence adds up.

const (
	signalNewCountry     = "new_country"
	signalForgedSender   = "forged_sender"
	signalBulkRecipients = "bulk_recipients"
	signalRedirect       = "redirect"
	signalReputation     = "reputation"
	// A login after failed logins: an owner mistyping a password twice
	// looks the same, so it needs another sign to suspend.
	signalCrack = "crack"
	// A login after at least the brute-force threshold of failures is
	// guessing, not a typo: it suspends on its own.
	signalBruteCrack = "brute_crack"
)

const (
	// Two weak signs, or one login after a brute-force run.
	mailboxCompromiseScore = 4
	// Evidence older than a week no longer describes the current session.
	mailboxEvidenceTTL = 7 * 24 * time.Hour
	// A thief plants a redirect soon after the login that stole the box.
	redirectAfterLoginWindow = 30 * 24 * time.Hour
	// A traveller's devices log in from two new countries in a day before
	// they send from there. Mail sent from one of the two with no login
	// first is somebody else using the password.
	newCountryPairWindow = 24 * time.Hour
	// Keys come from attacker-chosen values such as a forged sender
	// domain; rotating them must not grow the ledger.
	mailboxSignalKeysPerKind = 16
)

// mailboxSignal is one sign of compromise. since, when set, is when the
// evidence began, such as a redirect's file time or a webmail login.
// summary, when set, is the summary-class finding that reports the sign
// the first time the ledger holds it. Only a direct send (send) can
// establish a pair. Webmail submissions inherit their login's location.
// noticeOnly reports the sign without adding it to the ledger.
type mailboxSignal struct {
	kind        string
	key         string
	at          time.Time
	since       time.Time
	send        bool
	webmailSend bool
	noticeOnly  bool
	detail      string
	summary     alert.Finding
	source      *mailResponseSource
}

// A webmail send inherits its login's verdict. A release ends that
// evidence even if the session keeps submitting messages.
func (s mailboxSignal) afterRelease(cleared time.Time) bool {
	return s.at.After(cleared) && (!s.webmailSend || s.since.After(cleared))
}

// mailboxEvidenceScore weighs each kind of sign once, whatever its repeats.
func mailboxEvidenceScore(e store.MailboxEvidence) int {
	score := 0
	seen := make(map[string]bool)
	var datedRedirect bool
	for _, s := range e.Signals {
		if s.Kind == signalRedirect {
			datedRedirect = datedRedirect || !s.LastDatedRedirect.IsZero() || !s.Overflow && followsForeignLogin(s.First, e.LastNewCountry)
		}
		if seen[s.Kind] {
			continue
		}
		seen[s.Kind] = true
		switch s.Kind {
		case signalNewCountry, signalRedirect, signalBulkRecipients, signalCrack:
			score += 2
		case signalBruteCrack:
			score += mailboxCompromiseScore
		case signalForgedSender:
			score += 3
		case signalReputation:
			score++
		}
	}
	if send, _ := countryPair(e.Signals); send >= 0 {
		score += 2
	}
	if datedRedirect {
		score++
	}
	return score
}

// Country sightings are grouped by UTC day. Across adjacent days the
// nearest actual sightings are the last on one day and the first on the other.
func nearbyCountrySightings(a, b store.MailboxSignal) bool {
	return a.First.Sub(b.First).Abs() <= newCountryPairWindow ||
		a.Last.Sub(b.First).Abs() <= newCountryPairWindow ||
		a.First.Sub(b.Last).Abs() <= newCountryPairWindow ||
		a.Last.Sub(b.Last).Abs() <= newCountryPairWindow
}

func followsForeignLogin(created, login time.Time) bool {
	return !login.IsZero() && !created.Before(login) && created.Sub(login) <= redirectAfterLoginWindow
}

// expireMailboxEvidence drops evidence past its TTL. An incident whose
// evidence no longer adds up is over, so the next one reports again.
func expireMailboxEvidence(e *store.MailboxEvidence, now time.Time) {
	cutoff := now.Add(-mailboxEvidenceTTL)
	e.Signals = slices.DeleteFunc(e.Signals, func(s store.MailboxSignal) bool { return s.Last.Before(cutoff) })
	trimCountryEvents(e, cutoff)
	// An overflow row can outlive the qualifying redirect it includes.
	for i := range e.Signals {
		if e.Signals[i].LastDatedRedirect.Before(cutoff) {
			e.Signals[i].LastDatedRedirect = time.Time{}
		}
	}
	if e.ClearedAt.Before(cutoff) {
		e.ClearedAt = time.Time{}
	}
	if e.LastNewCountry.Before(now.Add(-redirectAfterLoginWindow)) {
		e.LastNewCountry = time.Time{}
	}
	if e.ReportedAt != nil && e.LegacyPairUntil.IsZero() {
		e.LegacyPairUntil = legacyPairExpiry(e)
	}
	if e.ReportedAt == nil || now.After(e.LegacyPairUntil) && mailboxEvidenceScore(*e) < mailboxCompromiseScore {
		clearMailboxReport(e)
	}
}

func clearMailboxReport(e *store.MailboxEvidence) {
	e.ReportedAt = nil
	e.LegacyPairUntil = time.Time{}
	e.MutedReport = false
	e.SendingHandled = false
}

// pruneMailboxEvidence expires every ledger, including those of mailboxes
// that never show another sign.
func pruneMailboxEvidence(db *store.DB, now time.Time) error {
	return db.PruneMailboxEvidence(func(_ string, e *store.MailboxEvidence) { expireMailboxEvidence(e, now) })
}

// A verified login can still report its new country when the ledger
// cannot be updated. During replay check for an earlier send notice
// without adding the old login to the evidence.
func (s mailboxSignal) loginNotice(mailbox string) []alert.Finding {
	if s.kind != signalNewCountry || s.send || s.webmailSend || s.summary.Check == "" {
		return nil
	}
	if db := store.Global(); db != nil {
		if e, err := db.GetMailboxEvidence(mailbox); err == nil {
			expireMailboxEvidence(&e, time.Now())
			if countryReported(e, s.key) {
				return nil
			}
		}
	}
	return []alert.Finding{s.summary}
}

func countryReported(e store.MailboxEvidence, country string) bool {
	if _, grouped := e.GroupedCountries[country]; grouped {
		return true
	}
	return slices.ContainsFunc(e.Signals, func(row store.MailboxSignal) bool {
		return row.Kind == signalNewCountry && !row.Overflow && row.Key == country
	})
}

// Release and new observations share the address lock. Drop it before
// resolving the response target, which may need to lock several aliases.
func saveMailboxSignal(db *store.DB, mailbox, addressID string, s mailboxSignal, now time.Time) (store.MailboxEvidence, bool, error) {
	unlock := lockMailResponse(addressID)
	defer unlock()
	// A release or suspension can hold this lock for a minute. Even
	// one weak sign saved after that wait can suspend a mailbox later.
	if s.source.check() != nil {
		return store.MailboxEvidence{}, false, nil
	}
	response := evidenceResponse{id: addressID}
	var history store.GeoHistory
	var released time.Time
	if s.kind == signalNewCountry {
		// The login reader commits the history before building its notice.
		// Recheck all countries, including those with a notice still pending.
		history, _ = db.GetGeoHistory(mailbox)
		if s.send && loginBeforeSend(history, s.key, s.at) {
			return store.MailboxEvidence{}, false, nil
		}
		// A stored release can predate ledger cutoffs. Apply it before
		// merging a row so an old notice cannot hide the first new one.
		var err error
		released, err = response.lastRelease(db, mailbox)
		if err != nil {
			return store.MailboxEvidence{}, false, err
		}
	}
	fresh := false
	e, err := db.UpdateMailboxEvidence(mailbox, func(e *store.MailboxEvidence) {
		if released.After(e.ClearedAt) && !released.Before(now.Add(-mailboxEvidenceTTL)) {
			discardReleasedEvidence(e, released)
		}
		if len(history.NewSince) > 0 {
			reconcileCountrySends(e, history.NewSince)
		}
		expireMailboxEvidence(e, now)
		if !s.afterRelease(e.ClearedAt) {
			return
		}
		fresh = recordMailboxSignal(e, s)
		if s.kind == signalNewCountry || s.kind == signalRedirect {
			dateMailboxRedirects(e)
		}
	})
	// An old country report can also be followed by a different kind
	// of evidence. A release must end that report before we act.
	if err == nil && s.kind != signalNewCountry && !e.LegacyPairUntil.IsZero() {
		e, err = response.currentEvidence(db, mailbox)
	}
	return e, fresh, err
}

// observeMailboxSignal adds a sign to the mailbox's ledger and returns its
// summary finding when the sign is new to the ledger. The first time the
// ledger reaches the compromise score it also suspends the mailbox and
// returns the one incident finding.
func observeMailboxSignal(cfg *config.Config, mailbox string, s mailboxSignal) (out []alert.Finding) {
	// A deferred login already got its freshness verdict when read,
	// even if another backlog line now prompted the retry.
	if s.noticeOnly || !s.summary.DeferredLog && replayTooOldToAct(s.at) {
		return s.loginNotice(mailbox)
	}
	mailbox = store.MailboxEvidenceKey(mailbox)
	if len(mailbox) > maxSprayMailboxBytes || !strings.Contains(mailbox, "@") {
		return s.loginNotice(mailbox)
	}
	if _, err := mail.ParseAddress("<" + mailbox + ">"); err != nil {
		return s.loginNotice(mailbox)
	}
	switch s.kind {
	case signalForgedSender, signalBulkRecipients:
		if cfg != nil && isHighVolumeSender(mailbox, cfg.EmailProtection.HighVolumeSenders) {
			return nil
		}
	case signalNewCountry, signalRedirect, signalReputation, signalCrack, signalBruteCrack:
	default:
		return nil
	}
	db := store.Global()
	if db == nil {
		return s.loginNotice(mailbox)
	}
	now := time.Now()
	if s.at.After(now) {
		s.at = now
	}
	if s.at.Before(now.Add(-mailboxEvidenceTTL)) {
		return s.loginNotice(mailbox)
	}
	if s.source != nil {
		defer func() {
			if s.source.pause != nil {
				out = append(out, *s.source.pause)
			}
		}()
	}
	addressID := evidenceAddressLock(activeMailBackend.name(), mailbox)
	e, fresh, err := saveMailboxSignal(db, mailbox, addressID, s, now)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: mailbox evidence for %s: %v\n", ts(), mailbox, err)
		return s.loginNotice(mailbox)
	}
	if fresh && s.summary.Check != "" {
		out = append(out, s.summary)
	}
	if mailboxResponseReported(e, s.kind) || mailboxEvidenceScore(e) < mailboxCompromiseScore {
		return out
	}

	response := evidenceResponse{hasBackend: hostHasMailBackend(), id: addressID, source: s.source,
		muted: mailboxCompromise{Subject: mailbox, Check: "email_mailbox_compromise"}.muted()}
	if response.muted && e.ReportedAt != nil {
		return out
	}
	if response.canSuspend(cfg) {
		response.id, response.ref, response.err = mailResponseTarget(mailbox)
		if response.err != nil {
			response.id = addressID
		}
	}
	// Release and reporting take these locks in the same order. Reading
	// again also discards claims overtaken by a concurrent report.
	unlock := lockMailResponse(response.id)
	defer unlock()
	unlockAddresses := lockResponseAddresses(db, response.id, mailbox)
	defer unlockAddresses()
	e, err = response.currentEvidence(db, mailbox)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: reading mailbox evidence for %s: %v\n", ts(), mailbox, err)
		return out
	}
	// Target resolution may have outlasted another reader's history update.
	if h, ok := db.GetGeoHistory(mailbox); ok {
		reconcileCountrySends(&e, h.NewSince)
	}
	expireMailboxEvidence(&e, time.Now())
	score := mailboxEvidenceScore(e)
	if mailboxResponseReported(e, s.kind) || !s.afterRelease(e.ClearedAt) || score < mailboxCompromiseScore {
		return out
	}
	if response.muted && e.ReportedAt != nil {
		return out
	}
	report := response.finding(cfg, db, mailbox, e, score, s.kind)
	if report.finding.Check != "" {
		out = append(out, report.finding)
	}
	if report.pending {
		return out
	}
	// A daemon restart between recording evidence and attempting the response
	// must leave the next observation able to finish the incident.
	if _, err := db.UpdateMailboxEvidence(mailbox, func(current *store.MailboxEvidence) {
		// A prune or an external release can end the incident during the
		// mail server call. Do not put its report back on the ledger.
		if mailboxEvidenceScore(*current) < mailboxCompromiseScore {
			return
		}
		current.ReportedAt = &now
		current.SendingHandled = report.sendingHandled
		current.MutedReport = report.muted
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: marking mailbox incident for %s: %v\n", ts(), mailbox, err)
	}
	return out
}

// cPanel releases by address. Stalwart's account IDs have a separate
// namespace and can cover several addresses.
func evidenceAddressLock(backend, mailbox string) string {
	id := store.MailboxSuspensionID(backend, mailbox)
	if backend == "stalwart" {
		return "mailbox-address:" + id
	}
	return id
}

// recordMailboxSignal reports whether the sign is new to the ledger.
func recordMailboxSignal(e *store.MailboxEvidence, s mailboxSignal) bool {
	first := s.at
	if s.kind == signalRedirect && !s.since.IsZero() && s.since.Before(first) {
		first = s.since
	}
	if len(s.key) > 256 {
		s.key = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(s.key)))
	}
	fresh := true
	if s.kind == signalNewCountry {
		e.LastNewCountry = maxTime(e.LastNewCountry, s.at)
		// A new UTC day needs another timing row, not another notice.
		fresh = !countryReported(*e, s.key)
	}
	keys, overflow := 0, -1
	for i := range e.Signals {
		old := &e.Signals[i]
		if old.Kind != s.kind {
			continue
		}
		keys++
		if old.Overflow {
			overflow = i
			continue
		}
		sameDay := old.First.Truncate(24 * time.Hour).Equal(first.Truncate(24 * time.Hour))
		if old.Key == s.key && (s.kind != signalNewCountry || sameDay) {
			if s.kind == signalNewCountry {
				noteCountryEvent(old, s)
			}
			old.Count++
			old.Last = maxTime(old.Last, s.at)
			if first.Before(old.First) {
				old.First = first
				if s.kind == signalNewCountry {
					old.Detail = truncateDaemon(s.detail, 300)
				}
				old.LastDatedRedirect = time.Time{}
			}
			return false
		}
	}
	next := store.MailboxSignal{Kind: s.kind, Key: s.key, First: first, Last: s.at, Count: 1, Detail: truncateDaemon(s.detail, 300)}
	if s.kind == signalNewCountry {
		next.Country = &store.MailboxCountry{}
		noteCountryEvent(&next, s)
	}
	if keys < mailboxSignalKeysPerKind {
		e.Signals = append(e.Signals, next)
		return fresh
	}
	// Keep a count for displaced keys without attributing their sightings
	// to any of the individual keys still named in the incident.
	oldest := mailboxOverflowRow(e.Signals, next)
	if overflow < 0 {
		old := &e.Signals[oldest]
		rememberGroupedCountry(e, *old)
		old.Key, old.Detail, old.Overflow = "", "Additional "+s.kind+" observations", true
		old.Country, old.LastSend = nil, time.Time{}
		return recordMailboxSignal(e, s)
	}
	summary, displaced := &e.Signals[overflow], e.Signals[oldest]
	rememberGroupedCountry(e, displaced)
	summary.Count += displaced.Count
	summary.LastDatedRedirect = maxTime(summary.LastDatedRedirect, displaced.LastDatedRedirect)
	if displaced.First.Before(summary.First) {
		summary.First = displaced.First
	}
	summary.Last = maxTime(summary.Last, displaced.Last)
	e.Signals[oldest] = next
	return fresh && s.kind == signalNewCountry
}

// Keep a qualifying pair so a run of logins cannot end a live incident.
// Keep the newest send too, in case the login reader is still catching up.
func mailboxOverflowRow(rows []store.MailboxSignal, next store.MailboxSignal) int {
	left, right, newestSend := -1, -1, -1
	if next.Kind == signalNewCountry {
		left, right = countryPair(append(rows, next))
		last := next.LastSend
		for i, row := range rows {
			if row.Kind == next.Kind && !row.Overflow && row.LastSend.After(last) {
				newestSend, last = i, row.LastSend
			}
		}
	}
	oldest := -1
	for i, row := range rows {
		if row.Kind != next.Kind || row.Overflow || i == left || i == right || i == newestSend {
			continue
		}
		if oldest < 0 || row.Last.Before(rows[oldest].Last) {
			oldest = i
		}
	}
	return oldest
}

// Preserve a confirmed creation time relationship after its login ages
// out or a newer login becomes the mailbox's most recent one.
func dateMailboxRedirects(e *store.MailboxEvidence) {
	for i := range e.Signals {
		redirect := &e.Signals[i]
		if redirect.Kind != signalRedirect || redirect.Overflow {
			continue
		}
		if !redirect.LastDatedRedirect.IsZero() || followsForeignLogin(redirect.First, e.LastNewCountry) ||
			slices.ContainsFunc(e.Signals, func(s store.MailboxSignal) bool {
				return s.Kind == signalNewCountry && !s.Overflow &&
					(followsForeignLogin(redirect.First, s.First) || followsForeignLogin(redirect.First, s.Last))
			}) {
			redirect.LastDatedRedirect = redirect.Last
		}
	}
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

type evidenceResponse struct {
	id, ref    string
	err        error
	hasBackend bool
	source     *mailResponseSource
	muted      bool
}

func (r evidenceResponse) canSuspend(cfg *config.Config) bool {
	return r.hasBackend && !r.muted && cfg != nil && cfg.AutoResponse.Enabled && !cfg.AutoResponseDryRunEnabled() && cfg.SuspendMailboxesEnabled()
}

// Older releases have a suspension record but no cutoff in the ledger.
func (r evidenceResponse) currentEvidence(db *store.DB, mailbox string) (store.MailboxEvidence, error) {
	e, err := db.GetMailboxEvidence(mailbox)
	if err != nil || len(e.Signals) == 0 {
		return e, err
	}
	released, err := r.lastRelease(db, mailbox)
	if err != nil || !released.After(e.ClearedAt) || released.Before(time.Now().Add(-mailboxEvidenceTTL)) {
		return e, err
	}
	return db.UpdateMailboxEvidence(mailbox, func(e *store.MailboxEvidence) {
		discardReleasedEvidence(e, released)
	})
}

func (r evidenceResponse) lastRelease(db *store.DB, mailbox string) (time.Time, error) {
	var released time.Time
	if activeMailBackend.name() == "stalwart" && r.ref == "" {
		// Observational mode must not contact the directory to get an ID.
		rows, err := db.ListMailboxSuspensions()
		if err != nil {
			return released, err
		}
		for _, row := range rows {
			if row.Backend == "stalwart" && store.MailboxEvidenceKey(row.Subject) == mailbox && row.ReleasedAt != nil {
				released = maxTime(released, *row.ReleasedAt)
			}
		}
	} else {
		row, _, err := db.GetMailboxSuspension(r.id)
		if err != nil {
			return released, err
		}
		if row.ReleasedAt != nil {
			released = *row.ReleasedAt
		}
	}
	return released, nil
}

func discardReleasedEvidence(e *store.MailboxEvidence, released time.Time) {
	e.ClearedAt = released
	e.Signals = slices.DeleteFunc(e.Signals, func(s store.MailboxSignal) bool { return !s.Last.After(released) })
	trimCountryEvents(e, released.Add(time.Nanosecond))
	for i := range e.Signals {
		s := &e.Signals[i]
		if !s.First.After(released) {
			// Of a group spanning release, only its last observation is
			// known to belong to the new incident. Keep redirect creation time.
			if s.Kind != signalRedirect {
				s.First = s.Last
			}
			s.Count = 1
		}
		s.LastDatedRedirect = time.Time{}
	}
	if !e.LastNewCountry.After(released) {
		e.LastNewCountry = time.Time{}
	}
	if e.ReportedAt != nil && !e.ReportedAt.After(released) {
		clearMailboxReport(e)
	}
	dateMailboxRedirects(e)
}

func mailboxSendingSignal(kind string) bool {
	return kind == signalForgedSender || kind == signalBulkRecipients || kind == signalReputation
}

// Another sending observation can resume a reported incident, and so can a
// newly guessed login once the rule that muted the report is gone. An ordinary
// login or a filter rescan must not replay old abuse.
func mailboxResponseReported(e store.MailboxEvidence, kind string) bool {
	if e.MutedReport && (kind == signalCrack || kind == signalBruteCrack) {
		return false
	}
	return e.ReportedAt != nil && (e.SendingHandled || !mailboxSendingSignal(kind))
}

type mailboxIncidentReport struct {
	finding        alert.Finding
	sendingHandled bool
	pending        bool
	muted          bool
}

// A rule saved after the sign was recorded can stop a suspension. The
// incident still reaches dispatch, where its own rule governs customer standing.
func (r evidenceResponse) finding(cfg *config.Config, db *store.DB, mailbox string, e store.MailboxEvidence, score int, trigger string) mailboxIncidentReport {
	// Declaring the mailbox compromised withdraws its login standing in
	// every response mode, as respondToCompromise does.
	mailboxResponseStanding.Load().Revoke(mailbox)
	signals := slices.Clone(e.Signals)
	slices.SortFunc(signals, func(a, b store.MailboxSignal) int { return a.First.Compare(b.First) })
	var latest time.Time
	sending := false
	var kinds []string
	for _, s := range signals {
		latest = maxTime(latest, s.Last)
		if !slices.Contains(kinds, s.Kind) {
			kinds = append(kinds, s.Kind)
		}
		sending = sending || mailboxSendingSignal(s.Kind)
	}
	// A muted send still contributes to the score. Only a new send can
	// bypass the hourly login limit or justify an account-wide hold.
	if e.ReportedAt != nil {
		sending = mailboxSendingSignal(trigger)
	}
	reason := fmt.Sprintf("compromise evidence scored %d: %s", score, strings.Join(kinds, ", "))

	evidence := evidenceLogin
	if sending {
		evidence = evidenceSending
	}
	report := mailboxIncidentReport{sendingHandled: sending}
	c := mailboxCompromise{Subject: mailbox, Ref: r.ref, Check: "email_mailbox_compromise", Reason: reason, Evidence: evidence, At: latest, source: r.source}
	result := mailResponseResult{err: r.err}
	if r.canSuspend(cfg) {
		if err := c.check(); err != nil {
			result.err = err
		} else if r.err == nil {
			result = applyMailResponse(db, r.id, c)
		}
	}
	applied := result.record
	var verb, todo string
	switch {
	case r.muted || errors.Is(result.err, errMailMuted):
		// A mute saved during a mail server lookup has the same effect as
		// one already present when the evidence reached the threshold.
		report.muted, report.sendingHandled = true, false
		if e.ReportedAt != nil {
			report.pending = true
			return report
		}
		verb, todo = "Would suspend", "A suppression rule covers this mailbox, so CSM leaves it active. If the mailbox is compromised, delete the rule and change the password now."
	case !r.hasBackend:
		verb, todo = "Would suspend", "This mail server has no mailbox suspension. Change the mailbox password now."
	case cfg == nil || !cfg.AutoResponse.Enabled:
		verb, todo = "Would suspend", "Automatic response is off. Change the mailbox password now."
	case cfg.AutoResponseDryRunEnabled():
		recordMailDryRun(c)
		verb, todo = "Would suspend", "Automatic response is in dry-run. Change the mailbox password now."
	case !cfg.SuspendMailboxesEnabled():
		verb, todo = "Would suspend", "Mailbox suspension is off (auto_response.suspend_mailboxes). Change the mailbox password now."
	default:
		report.sendingHandled = (sending || result.stopped) && !applied.OutgoingPending
		switch {
		case errors.Is(result.err, errMailSuppressed):
			// A later observation may finish the response after repair.
			report.pending = true
			verb, todo = "Would suspend", "Automatic mailbox changes are paused. Change the mailbox password now."
		case result.withheld != "":
			verb = "Would suspend"
			todo = fmt.Sprintf("Mailbox suspension is paused for %s after %d suspensions in the last hour. Change the mailbox password now.", result.withheld, mailboxSuspensionsPerHour)
		case result.changed:
			verb = "Suspended"
			todo = mailRestrictionDetails(result.record) + " Have the customer change the mailbox password."
			if result.recorded {
				todo += " Release the restrictions on the Email page, Suspended tab."
			} else {
				todo += " CSM could not save the suspension. Check the action log and release the restrictions on the mail server."
			}
		case result.stopped:
			if e.ReportedAt != nil && !e.MutedReport {
				report.pending = applied.OutgoingPending
				return report
			}
			verb, todo = "Already restricted", "The mailbox or its account is already restricted. Review the existing restrictions and change the mailbox password."
		default:
			verb, todo = "Could not suspend", "Protection could not be confirmed. Change the mailbox password now."
			if result.err != nil {
				todo += " " + result.err.Error()
			}
		}
	}
	RecordCompromisedDomain(extractDomainFromEmail(mailbox))

	var details strings.Builder
	details.WriteString("Evidence:\n")
	for _, s := range signals {
		fmt.Fprintf(&details, "  %s  %s", s.First.UTC().Format("2006-01-02 15:04 UTC"), s.Detail)
		if s.Count > 1 {
			fmt.Fprintf(&details, " (%d times, last %s)", s.Count, s.Last.UTC().Format("2006-01-02 15:04 UTC"))
		}
		details.WriteString("\n")
	}
	details.WriteString("\n" + todo)
	if slices.ContainsFunc(signals, func(s store.MailboxSignal) bool { return s.Kind == signalRedirect }) {
		details.WriteString(" The redirect above is left in place as evidence; remove it after review.")
	}

	_, domain, tenant := splitMailAccount(mailbox)
	if applied.Account != "" {
		tenant = applied.Account
	} else if tenant == "" && domain != "" && activeMailBackend.name() != "stalwart" {
		tenant = lookupCPanelUser(domain)
	}
	f := []alert.Finding{{
		Severity:  alert.Critical,
		Check:     "email_mailbox_compromise",
		Message:   fmt.Sprintf("%s mailbox %s: compromise evidence scored %d", verb, mailbox, score),
		Details:   details.String(),
		Mailbox:   mailbox,
		Domain:    domain,
		Timestamp: time.Now(),
	}}
	stampMailAccountOwner(f, mailbox)
	// The response resolved its own owner; a separate cache must not
	// replace that account or erase it while retaining the mailbox claim.
	if tenant != "" {
		f[0].TenantID = tenant
	}
	report.finding = f[0]
	return report
}
