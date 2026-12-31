package daemon

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/webui"
)

// compromiseEvidence says what a trigger saw. Sending evidence means abuse is
// already going out; login evidence means only that a password was cracked.
type compromiseEvidence uint8

const (
	evidenceSending compromiseEvidence = iota + 1
	evidenceLogin
)

// mailboxCompromise is one trigger's request to stop an abused credential.
// Subject is a mailbox ("user@domain"), a bare hosting account (no '@' or
// '.'), or a domain whose owning account is held.
type mailboxCompromise struct {
	Subject  string
	Ref      string
	Check    string
	Reason   string
	Evidence compromiseEvidence
	At       time.Time
	replay   mailReplay
	Previous store.MailboxSuspension
	source   *mailResponseSource
}

// Keep the clock and the release the detector saw together. The clock
// can change again before the response gets the mailbox lock.
type mailReplay struct {
	at      time.Time
	release *time.Time
	through time.Time
}

// Only dispatched login and filter findings carry a source. The incident
// has a different check and no filter path, so it cannot stand in for one.
type mailResponseSource struct {
	cfg     *config.Config
	finding alert.Finding
	pause   *alert.Finding
}

var errMailSuppressed = errors.New("mail response suppressed")

// Muting the incident itself still leaves a report in the ledger. Pausing
// the source finding instead leaves the response open for another attempt.
var errMailMuted = fmt.Errorf("incident muted: %w", errMailSuppressed)

func (s *mailResponseSource) check() error {
	if s == nil || s.cfg == nil {
		return nil
	}
	suppressed, err := state.SuppressedAt(cmp.Or(s.cfg.Suppressions.RulesDir, s.cfg.StatePath), s.finding)
	if err != nil {
		s.pause = checks.SuppressionsPause(s.cfg, err, []alert.Finding{s.finding})
	} else if !suppressed {
		return nil
	}
	return errMailSuppressed
}

// liveMailRules holds the suppression rules for mail responses that act before
// their finding reaches the dispatcher.
var liveMailRules atomic.Pointer[state.Store]

// muted reports whether a rule covers the finding this response belongs to.
// Unreadable rules mute nothing: a stolen mailbox that keeps sending costs
// every customer on the server, and a wrong suspension can be released.
func (c mailboxCompromise) muted() bool {
	rules := liveMailRules.Load()
	if rules == nil {
		return false
	}
	f := alert.Finding{Check: c.Check}
	if f.Mailbox, f.Domain, _ = splitMailAccount(c.Subject); f.Mailbox == "" && strings.Contains(c.Subject, ".") {
		f.Domain = c.Subject
	}
	return rules.IsSuppressed(f, rules.LoadSuppressions())
}

// check runs right before each mail server change, since a rule can be saved
// while the response waits for a lock or an earlier change.
func (c mailboxCompromise) check() error {
	if err := c.source.check(); err != nil {
		return err
	}
	if c.muted() {
		return errMailMuted
	}
	return nil
}

// mailBackend is the mail server's side of a suspension. suspend fills Kind,
// Account, Ref and Applied; the caller stamps the rest of the record.
type mailBackend interface {
	name() string
	suspend(c mailboxCompromise) (store.MailboxSuspension, error)
	release(rec store.MailboxSuspension, actor string) error
	active(recs []store.MailboxSuspension) (map[string]bool, error)
}

var activeMailBackend mailBackend = cpanelMailBackend{}

// Keep the server mutation, record update and evidence reset in one critical
// section. References include waiters so a lock cannot be replaced underneath
// them; idle subjects do not accumulate in this map.
var mailResponseLocks = struct {
	sync.Mutex
	entries map[string]*mailResponseLock
}{entries: make(map[string]*mailResponseLock)}

type mailResponseLock struct {
	mu   sync.Mutex
	refs int
}

func lockMailResponse(key string) func() {
	mailResponseLocks.Lock()
	l := mailResponseLocks.entries[key]
	if l == nil {
		l = &mailResponseLock{}
		mailResponseLocks.entries[key] = l
	}
	l.refs++
	mailResponseLocks.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		mailResponseLocks.Lock()
		l.refs--
		if l.refs == 0 {
			delete(mailResponseLocks.entries, key)
		}
		mailResponseLocks.Unlock()
	}
}

// respondToCompromise is the one entry point for stopping an abused mail
// credential. It honours the auto-response switch and dry-run, never repeats
// an active suspension, and after a release acts again only on evidence
// dated after it. It reports whether sending from the subject is stopped.
func respondToCompromise(cfg *config.Config, c mailboxCompromise) bool {
	return compromiseResponse(cfg, c).stopped
}

// compromiseResponse is respondToCompromise with the mail server's answer. A
// zero result means auto-response, dry-run or the setting kept it from acting.
func compromiseResponse(cfg *config.Config, c mailboxCompromise) mailResponseResult {
	// The detection withdraws the mailbox's login standing whatever the
	// response mode does on the mail server: whoever cracked it may have
	// earned standing on it.
	mailboxResponseStanding.Load().Revoke(c.Subject)
	return restrictCompromisedMail(cfg, c)
}

// A response that was muted can resume during the alert cooldown. Only the
// detection itself changes login standing and rate correlation.
func restrictCompromisedMail(cfg *config.Config, c mailboxCompromise) mailResponseResult {
	now := time.Now()
	stamp := now.Format("2006-01-02 15:04:05")
	if cfg == nil || !cfg.AutoResponse.Enabled {
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: would suspend %s (auto_response disabled)\n", stamp, c.Subject)
		return mailResponseResult{}
	}
	if c.muted() {
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: %s left active, a suppression rule covers %s\n", stamp, c.Subject, c.Check)
		return mailResponseResult{err: errMailMuted}
	}
	if cfg.AutoResponseDryRunEnabled() {
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: would suspend %s (dry-run)\n", stamp, c.Subject)
		recordMailDryRun(c)
		return mailResponseResult{}
	}
	// An account's outgoing hold for a domain is not a mailbox suspension.
	if strings.Contains(c.Subject, "@") && !cfg.SuspendMailboxesEnabled() {
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: would suspend %s (auto_response.suspend_mailboxes off)\n", stamp, c.Subject)
		return mailResponseResult{}
	}

	id, ref, err := mailResponseTarget(c.Subject)
	c.Ref = ref
	var result mailResponseResult
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: could not resolve %s: %v\n", stamp, c.Subject, err)
		result.err = err
		result.record.Backend = activeMailBackend.name()
	} else {
		unlock := lockMailResponse(id)
		defer unlock()
		db := store.Global()
		unlockAddresses := lockResponseAddresses(db, id, c.Subject)
		defer unlockAddresses()
		result = applyMailResponse(db, id, c)
	}
	return result
}

// The caller holds the response ID lock. Stalwart may have to finish an
// external release for a different alias before recording a new suspension.
// Acquire address locks in order even when two accounts have traded aliases.
func lockResponseAddresses(db *store.DB, id, subject string) func() {
	address := evidenceAddressLock(activeMailBackend.name(), subject)
	if address == id {
		return func() {}
	}
	if db != nil {
		prev, found, err := db.GetMailboxSuspension(id)
		if err == nil && found && prev.ReleasedAt == nil {
			other := evidenceAddressLock(prev.Backend, prev.Subject)
			if other != address && other != id {
				unlockFirst := lockMailResponse(min(other, address))
				unlockLast := lockMailResponse(max(other, address))
				return func() {
					unlockLast()
					unlockFirst()
				}
			}
		}
	}
	return lockMailResponse(address)
}

func recordMailDryRun(c mailboxCompromise) {
	actionlog.Write(actionlog.Record{Op: dryRunMailOp(c.Subject), Target: c.Subject, Reason: c.Reason, Result: actionlog.DryRun})
}

func mailResponseTarget(subject string) (id, ref string, err error) {
	id = store.MailboxSuspensionID(activeMailBackend.name(), subject)
	if b, ok := activeMailBackend.(stalwartMailBackend); ok {
		ref, err = b.resolve(subject)
		if err == nil {
			id = stalwartSuspensionID(ref)
		}
	}
	return id, ref, err
}

type mailResponseResult struct {
	record   store.MailboxSuspension
	stopped  bool
	changed  bool
	recorded bool
	err      error
	// withheld names the allowance that kept the mailbox open.
	withheld string
}

// The caller holds the target's lifecycle lock through the server and store updates.
func applyMailResponse(db *store.DB, id string, c mailboxCompromise) mailResponseResult {
	stamp := time.Now().Format("2006-01-02 15:04:05")
	backend := activeMailBackend
	var incidentStart time.Time
	var retained store.MailboxSuspension
	var previous store.MailboxSuspension
	if db != nil {
		prev, ok, err := db.GetMailboxSuspension(id)
		if err == nil && ok {
			previous = prev
		}
		if !c.replay.at.IsZero() && (previous.ReleasedAt == nil || previous.ReleasedAt.IsZero()) {
			// A release may have cleared the ledger while this response
			// waited, even if its suspension record is now unreadable.
			release := mailLogRelease(db, c.Subject)
			now := time.Now()
			if c.replay.saw(release) {
				now = c.replay.at
			}
			if !c.At.After(release.through(now)) {
				return mailResponseResult{}
			}
		}
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "[%s] auto-suspend: reading suspension record for %s: %v\n", stamp, c.Subject, err)
		case ok && prev.ReleasedAt == nil:
			// Trust the row only while the mail server agrees: a suspension
			// lifted outside CSM, or one whose state cannot be read, must
			// not stop a new response. Suspending again is idempotent.
			live, statusErr := backend.active([]store.MailboxSuspension{prev})
			still, known := live[prev.ID]
			// Only a fresh abusive send can finish an interrupted suspension.
			if known && still && (!prev.OutgoingPending || c.Evidence != evidenceSending) {
				return mailResponseResult{stopped: true, record: prev}
			}
			if statusErr != nil {
				fmt.Fprintf(os.Stderr, "[%s] auto-suspend: %v; suspending %s again\n", stamp, statusErr, c.Subject)
			}
			if !known || still {
				retained = prev
			} else {
				_, err := completeMailboxRelease(db, prev, releasedOutsideCSM, false, nil)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[%s] auto-suspend: recording external release for %s: %v\n", stamp, prev.Subject, err)
				}
				// Status may have been unavailable during the startup scan.
				if !c.replay.at.IsZero() && !c.At.After(usableReleaseTime(prev.SuspendedAt, c.replay.at)) {
					return mailResponseResult{}
				}
				if err == nil {
					break
				}
				// Failed bookkeeping must not leave a newly abused mailbox open.
			}
			if strings.Contains(c.Subject, "@") && store.MailboxEvidenceKey(prev.Subject) == store.MailboxEvidenceKey(c.Subject) {
				incidentStart = releaseIncidentStart(db, prev, time.Now())
			}
		case ok && !prev.ReleasedAt.IsZero() && c.settledBy(prev, time.Now()):
			fmt.Fprintf(os.Stderr, "[%s] auto-suspend: %s was released at %s, after this evidence; not suspending again\n",
				stamp, c.Subject, prev.ReleasedAt.Format(time.RFC3339))
			return mailResponseResult{}
		}
	}

	// Sending abuse bypasses the cap but still consumes a slot. Serialize
	// its record with login decisions so they see every completed response.
	if db != nil && strings.Contains(c.Subject, "@") {
		mailboxCapMu.Lock()
		defer mailboxCapMu.Unlock()
		// Count at lock acquisition: status reads and other suspensions
		// may have completed while this caller waited.
		if c.Evidence == evidenceLogin {
			if label, capped := capMailboxSuspension(db, id, c, time.Now()); capped {
				fmt.Fprintf(os.Stderr, "[%s] auto-suspend: %s not suspended: %s reached its hourly limit\n", stamp, c.Subject, label)
				return mailResponseResult{withheld: label}
			}
		}
	}
	c.Previous = retained
	applied, err := backend.suspend(c)
	if errors.Is(err, errMailSuppressed) {
		return mailResponseResult{err: err}
	}
	if errors.Is(err, errMailAlreadyRestricted) {
		return mailResponseResult{stopped: true}
	}
	if err != nil {
		if applied.OutgoingPending {
			return mailResponseResult{stopped: true, record: applied, err: err}
		}
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: could not stop %s: %v\n", stamp, c.Subject, err)
		return mailResponseResult{record: store.MailboxSuspension{Backend: backend.name()}, err: err}
	}
	mailboxApplied := applied.Kind == store.SuspensionKindMailbox
	if retained.Account == applied.Account {
		parts := slices.Clone(retained.Applied)
		for _, part := range applied.Applied {
			if !slices.Contains(parts, part) {
				parts = append(parts, part)
			}
		}
		applied.Applied = parts
	}
	if slices.Contains(applied.Applied, store.AppliedHoldOutgoing) {
		applied.Kind = store.SuspensionKindAccount
	}
	rec := store.MailboxSuspension{
		ID:              id,
		Backend:         backend.name(),
		Subject:         c.Subject,
		Kind:            applied.Kind,
		Account:         applied.Account,
		Ref:             applied.Ref,
		Applied:         applied.Applied,
		Check:           c.Check,
		Reason:          c.Reason,
		SuspendedAt:     time.Now(),
		IncidentStart:   incidentStart,
		OutgoingPending: applied.OutgoingPending,
	}
	rec.RecentMailboxSuspensions = updatedMailboxSuspensionHistory(previous, rec, mailboxApplied)
	result := mailResponseResult{stopped: true, changed: true, record: rec}
	if db != nil {
		if err := db.PutMailboxSuspension(rec); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] auto-suspend: recording suspension of %s: %v\n", stamp, c.Subject, err)
		} else {
			result.recorded = true
		}
	}
	return result
}

// Live observations that waited for a release belong to the window it
// cleared. A replay built afterwards can establish a new burst even if
// the server lifted the restriction before CSM noticed.
func (c mailboxCompromise) settledBy(prev store.MailboxSuspension, now time.Time) bool {
	through := *prev.ReleasedAt
	if !c.replay.at.IsZero() && store.MailboxEvidenceKey(prev.Subject) == store.MailboxEvidenceKey(c.Subject) {
		// A different release cleared this window while it waited, even
		// if the clock stepped back and the release looks older.
		if !c.replay.saw(mailRelease{record: prev}) {
			return true
		}
		if prev.ReleasedBy == releasedOutsideCSM || through.After(c.replay.at) {
			through = usableReleaseTime(prev.SuspendedAt, c.replay.at)
		}
	} else if c.replay.at.IsZero() && c.Evidence == evidenceSending && strings.Contains(c.Subject, "@") && through.After(now) {
		through = usableReleaseTime(prev.SuspendedAt, now)
	}
	return !c.At.After(through)
}

func mailRestrictionDetails(rec store.MailboxSuspension) string {
	switch {
	case slices.Contains(rec.Applied, store.AppliedDisableSignIn):
		return "Sign-ins are stopped, which also stops sending. Sessions that are already open stay open until they end."
	case slices.Contains(rec.Applied, store.AppliedHoldOutgoing):
		return fmt.Sprintf("Outgoing mail is held for cPanel account %s. Review its mailbox login restrictions.", rec.Account)
	case !slices.Contains(rec.Applied, store.AppliedSuspendLogin):
		return "Only outgoing mail is stopped; logins may still work."
	case !slices.Contains(rec.Applied, store.AppliedSuspendOutgoing):
		return "Only logins are stopped; outgoing mail was not suspended."
	default:
		return "Logins and outgoing mail are stopped."
	}
}

// hostHasMailBackend reports whether this host has a mail server CSM can
// suspend accounts on. selectMailBackend replaces it on a Stalwart host. var
// so tests can stand in for a cPanel host.
var hostHasMailBackend = func() bool { return platform.Detect().IsCPanel() }

func isStolenLogin(f alert.Finding) bool {
	return f.Check == "mail_account_compromised" && (f.Severity == alert.Critical || f.CompromiseSign) && trustedMailLogin(f.Observation)
}

// stolenLoginResponses records each Critical login after brute force as
// crack evidence in its mailbox's ledger, and each High login after a few
// failures marked as a sign. A guessed login needs no other sign to suspend;
// a weaker crack does. Other High findings (login standing, an established
// multi-mailbox source, spray advisories) add nothing. A guessed bare cPanel
// account login holds its outgoing mail.
func stolenLoginResponses(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	var out []alert.Finding
	for _, f := range findings {
		if !isStolenLogin(f) {
			continue
		}
		// The default backend is also present on hosts without cPanel.
		// There, an alternate separator names a different login.
		cpanel := activeMailBackend.name() == "cpanel" && hostHasMailBackend()
		subject := f.Mailbox
		if cpanel {
			subject = loginMailbox(subject)
		}
		if subject == "" {
			continue
		}
		if !strings.Contains(subject, "@") {
			// The cPanel account's own login opens cPanel and every mailbox.
			// Guessed after a brute-force run, its outgoing mail is held; a
			// few failures may be the owner mistyping, so those only alert.
			if f.BruteForced && cpanel {
				out = append(out, holdCrackedAccount(cfg, subject, f)...)
			}
			continue
		}
		s := mailboxSignal{kind: signalCrack, key: f.SourceIP, at: f.Timestamp, source: &mailResponseSource{cfg: cfg, finding: f},
			detail: "login from " + f.SourceIP + " after failed logins"}
		if f.BruteForced {
			s.kind, s.detail = signalBruteCrack, "login from "+f.SourceIP+" after brute-force failures"
		}
		out = append(out, observeMailboxSignal(cfg, subject, s)...)
	}
	return out
}

// holdCrackedAccount holds the outgoing mail of a cPanel account whose own
// login was guessed, and tells staff what was done and what is left to them.
func holdCrackedAccount(cfg *config.Config, subject string, f alert.Finding) []alert.Finding {
	// A buffered account login must expire just like mailbox evidence.
	if f.Timestamp.Before(time.Now().Add(-mailboxEvidenceTTL)) {
		return nil
	}
	source := &mailResponseSource{cfg: cfg, finding: f}
	res := compromiseResponse(cfg, mailboxCompromise{Subject: subject, Check: f.Check, Reason: f.Message, Evidence: evidenceLogin, At: f.Timestamp, source: source})
	if errors.Is(res.err, errMailSuppressed) {
		if source.pause != nil {
			return []alert.Finding{*source.pause}
		}
		return nil
	}
	if !res.changed && res.err == nil {
		return nil
	}
	out := alert.Finding{Severity: alert.Critical, Check: "email_mailbox_response", TenantID: subject, Timestamp: time.Now()}
	if res.record.Account != "" {
		out.TenantID = res.record.Account
	}
	if res.err != nil {
		out.Message = fmt.Sprintf("Could not hold outgoing mail for cPanel account %s after its own password was guessed: %v", subject, res.err)
		out.Details = "Protection could not be confirmed. Change the cPanel password now."
	} else {
		out.Message = fmt.Sprintf("Outgoing mail held for cPanel account %s after its own password was guessed", out.TenantID)
		out.Details = "That password unlocks every mailbox and the cPanel login. Change the cPanel password."
		if res.recorded {
			out.Details += " Then release the hold on the Email page, Suspended tab."
		} else {
			out.Details += " CSM could not save the suspension. Check the action log and release the hold on the mail server."
		}
	}
	return []alert.Finding{out}
}

// dryRunMailOp names the operation a dry run would have performed.
func dryRunMailOp(subject string) string {
	if strings.Contains(subject, "@") {
		return "respond.suspend_mailbox"
	}
	return "respond.hold_outgoing_mail"
}

// loginMailbox turns cPanel's alternative login forms, user+domain and
// user%domain, into the mailbox address they name. Those spellings are
// literal account names on Stalwart.
func loginMailbox(name string) string {
	if activeMailBackend.name() == "cpanel" {
		return platform.CPanelLoginMailbox(name)
	}
	return name
}

// Customer summaries and per-name limits keep the spelling recorded at
// login. Guess checks and revocation also need the other spellings.
func mailboxLoginNames(account string) []string {
	mailbox := normalizeSprayMailbox(loginMailbox(strings.TrimSpace(account)))
	names := []string{mailbox}
	local, domain, ok := strings.Cut(mailbox, "@")
	if !ok || activeMailBackend.name() != "cpanel" {
		return names
	}
	for _, sep := range platform.CPanelLoginSeparators {
		alias := local + string(sep) + domain
		// Only the address form loses a domain's final dot at login.
		for _, name := range []string{alias, alias + "."} {
			if normalizeSprayMailbox(loginMailbox(name)) == mailbox {
				names = append(names, name)
			}
		}
	}
	return names
}

// releasedOutsideCSM marks a suspension the mail server no longer applies,
// lifted by someone outside CSM.
const releasedOutsideCSM = "outside CSM"

var errSuspensionAlreadyReleased = errors.New("mailbox suspension already released")

// mailboxSuspensionStatus is a stored suspension with its live state.
type mailboxSuspensionStatus struct {
	store.MailboxSuspension
	Active        bool
	StatusUnknown bool
}

// listMailboxSuspensions returns every stored suspension with the mail
// server's live state. One the server no longer applies is marked released
// outside CSM; one whose state cannot be read stays as it was. Only the
// backend that made a row can read it: after the host's mail server changes,
// the other backend's rows show an unknown state.
func listMailboxSuspensions() ([]mailboxSuspensionStatus, error) {
	db := store.Global()
	if db == nil {
		return nil, errors.New("state store not open")
	}
	rows, err := db.ListMailboxSuspensions()
	if err != nil {
		return nil, err
	}
	backend := activeMailBackend
	var open []store.MailboxSuspension
	for _, r := range rows {
		if r.ReleasedAt == nil && r.Backend == backend.name() {
			open = append(open, r)
		}
	}
	live := map[string]bool{}
	if len(open) > 0 {
		var statusErr error
		if live, statusErr = backend.active(open); statusErr != nil {
			fmt.Fprintf(os.Stderr, "[%s] mailbox suspensions: %v\n", time.Now().Format("2006-01-02 15:04:05"), statusErr)
		}
	}
	out := make([]mailboxSuspensionStatus, 0, len(rows))
	for _, r := range rows {
		unlock := lockMailResponse(r.ID)
		current, found, readErr := db.GetMailboxSuspension(r.ID)
		if readErr != nil {
			unlock()
			return nil, readErr
		}
		if !found {
			unlock()
			continue
		}
		st := mailboxSuspensionStatus{MailboxSuspension: current}
		if current.ReleasedAt == nil {
			active, known := live[r.ID]
			switch {
			case !current.SuspendedAt.Equal(r.SuspendedAt):
				// The batched status predates a new suspension. Never apply
				// it to that generation, even if it reported no restrictions.
				st.StatusUnknown = true
			case !known:
				st.StatusUnknown = true
			case active:
				st.Active = true
			default:
				// Nobody said it was a false alarm, so treat it as a compromise.
				at, err := finishMailboxRelease(db, current, releasedOutsideCSM, false, nil)
				if err != nil {
					st.StatusUnknown = true
					break
				}
				st.ReleasedAt, st.ReleasedBy = &at, releasedOutsideCSM
				st.OutgoingPending = false
			}
		}
		unlock()
		out = append(out, st)
	}
	return out, nil
}

// releaseMailboxSuspension lifts a suspension CSM made, at an operator's
// request, and forgets the evidence behind it so signs from before the
// release cannot suspend the mailbox again. Unless the operator calls it a
// false alarm, the incident's sends are forgotten too.
func releaseMailboxSuspension(id, actor string, falseAlarm bool) error {
	unlock := lockMailResponse(id)
	defer unlock()
	db := store.Global()
	if db == nil {
		return errors.New("state store not open")
	}
	rec, ok, err := db.GetMailboxSuspension(id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s", store.ErrMailboxSuspensionNotFound, id)
	}
	if rec.ReleasedAt != nil {
		return errSuspensionAlreadyReleased
	}
	backend := activeMailBackend
	if rec.Backend != backend.name() {
		return fmt.Errorf("suspension was made through %s; this host uses %s", rec.Backend, backend.name())
	}
	_, err = finishMailboxRelease(db, rec, actor, falseAlarm, func() error { return backend.release(rec, actor) })
	return err
}

// The caller holds the subject lock through both evidence and record updates.
func finishMailboxRelease(db *store.DB, rec store.MailboxSuspension, actor string, falseAlarm bool, lift func() error) (time.Time, error) {
	addressID := evidenceAddressLock(rec.Backend, rec.Subject)
	if addressID != rec.ID {
		// Stalwart releases by account ID. Evidence and observational
		// reports are keyed by the address even if its lookup fails.
		unlock := lockMailResponse(addressID)
		defer unlock()
	}
	return completeMailboxRelease(db, rec, actor, falseAlarm, lift)
}

// The caller holds both the suspension and address locks.
func completeMailboxRelease(db *store.DB, rec store.MailboxSuspension, actor string, falseAlarm bool, lift func() error) (time.Time, error) {
	profiles, cached, err := prepareSenderRelease(db, rec.Subject)
	if err != nil {
		if lift != nil || profiles == nil {
			return time.Time{}, err
		}
		// The server already lifted the restriction. Clear every readable
		// spelling and keep damaged records unavailable to the detector.
		fmt.Fprintf(os.Stderr, "[%s] external mailbox release: %v\n", ts(), err)
	}
	if lift != nil {
		if err := lift(); err != nil {
			return time.Time{}, err
		}
	}
	now := time.Now()
	var since time.Time
	if !falseAlarm && len(profiles) > 0 {
		since = releaseIncidentStart(db, rec, now)
	}
	for key, profile := range profiles {
		if falseAlarm {
			profile.AcceptReleaseDay(senderDayKey(now))
		} else {
			profile.Forget(senderDayKey(since))
		}
		profile.Expire(senderHistoryCutoffs(now))
		profiles[key] = profile
	}
	if err := db.MarkMailboxSuspensionReleased(rec.ID, now, actor, profiles); err != nil {
		return time.Time{}, err
	}
	for _, key := range cached {
		senderWindows.Delete(key)
	}
	forgetCloudRelayEvidence(rec.Subject)
	bulkRecipientWindows.Delete(store.MailboxEvidenceKey(rec.Subject))
	if !strings.Contains(rec.Subject, "@") && strings.Contains(rec.Subject, ".") {
		// The spam-outbreak governor held this domain; restart its dedup
		// window so the same blast does not hold it again at once.
		recordRecentOutgoingMailHold(rec.Subject)
	}
	return now, nil
}

// A release drops both send windows under the address lock. Read the
// cutoff once as each window starts, including on Stalwart where finding
// an older release by address requires a walk of the suspension records.
func (d *sendDetection) acceptReplay(window *mailReplay, user string, at time.Time) bool {
	if window.at.IsZero() {
		window.at = time.Now()
		if db := store.Global(); db != nil {
			release := mailLogRelease(db, user)
			window.release, window.through = release.key(), release.through(window.at)
			if rec := release.record; rec.ReleasedAt != nil && rec.ReleasedAt.After(window.at) {
				window.through = maxTime(window.through, usableReleaseTime(rec.SuspendedAt, window.at))
			}
		}
	}
	if !at.After(window.through) {
		return false
	}
	d.replay = *window
	return true
}

type mailRelease struct {
	record  store.MailboxSuspension
	cleared time.Time
}

func (r mailReplay) saw(release mailRelease) bool {
	key := release.key()
	return key != nil && r.release != nil && r.release.Equal(*key)
}

// For an outside release, a status check and the later write of its
// discovery time refer to the same suspension. A new suspension has its
// own date. Keep the date even if the replay clock has not reached it.
func (r mailRelease) key() *time.Time {
	if r.record.ReleasedBy == releasedOutsideCSM {
		at := r.record.SuspendedAt
		return &at
	}
	if at := r.record.ReleasedAt; at != nil && !at.IsZero() {
		return at
	}
	if !r.cleared.IsZero() {
		at := r.cleared
		return &at
	}
	return nil
}

// A release writes both dates atomically. Older stores may have only the
// suspension record, and either copy can be unreadable. An outside release
// is dated when we noticed it, possibly after abuse had already resumed.
func mailLogRelease(db *store.DB, user string) mailRelease {
	backend := activeMailBackend.name()
	mailbox := store.MailboxEvidenceKey(user)
	var rec store.MailboxSuspension
	var readErr error
	if backend != "stalwart" {
		rec, _, readErr = db.GetMailboxSuspension(store.MailboxSuspensionID(backend, user))
		if readErr != nil {
			rec = store.MailboxSuspension{}
		}
	}
	var cleared time.Time
	if e, err := db.GetMailboxEvidence(mailbox); err == nil {
		cleared = e.ClearedAt
	}
	// Stalwart keys suspensions by account ID, which is not in the send
	// log. The ledger, on the other hand, is shared across backends.
	if backend == "stalwart" || readErr != nil || !cleared.IsZero() && (rec.ReleasedAt == nil || !rec.ReleasedAt.Equal(cleared)) {
		// Even a damaged list returns the readable rows, newest first.
		rows, _ := db.ListMailboxSuspensions()
		for _, row := range rows {
			if store.MailboxEvidenceKey(row.Subject) != mailbox {
				continue
			}
			if row.Backend != backend {
				if row.ReleasedAt != nil && row.ReleasedAt.Equal(cleared) {
					cleared = time.Time{}
				}
			} else if rec.ID == "" && (row.ReleasedAt != nil || row.ReleasedBy != "") {
				rec = row
			}
		}
	}
	return mailRelease{record: rec, cleared: cleared}
}

func (r mailRelease) through(now time.Time) time.Time {
	rec := r.record
	switch {
	case rec.ReleasedBy == releasedOutsideCSM:
		return usableReleaseTime(rec.SuspendedAt, now)
	case rec.ReleasedAt != nil && !rec.ReleasedAt.IsZero() && !rec.ReleasedAt.After(now):
		return *rec.ReleasedAt
	case !r.cleared.IsZero() && !r.cleared.After(now):
		return r.cleared
	case rec.ReleasedAt != nil && rec.ReleasedAt.IsZero() || rec.ReleasedAt == nil && rec.ReleasedBy != "":
		// If only the date was lost, the release still settled the
		// sends that led to the suspension.
		return usableReleaseTime(rec.SuspendedAt, now)
	}
	return time.Time{}
}

// usableReleaseTime drops a release dated ahead of a clock that moved back:
// it would hide new sends until the clock catches up.
func usableReleaseTime(at, now time.Time) time.Time {
	if at.After(now) {
		return time.Time{}
	}
	return at
}

func releaseIncidentStart(db *store.DB, rec store.MailboxSuspension, now time.Time) time.Time {
	start, err := db.MailboxIncidentStart(rec.ID, senderHourWindow)
	if err == nil {
		return start
	}
	// A repeated sign can start before the ledger TTL. Without its date,
	// no retained source country or volume is trustworthy.
	fmt.Fprintf(os.Stderr, "[%s] mailbox release: read incident start for %s: %v\n", ts(), rec.Subject, err)
	return now.UTC().AddDate(0, 0, -senderCountryMemoryDays)
}

// mailboxSuspensionsAPI serves the web UI's suspension list and Release.
type mailboxSuspensionsAPI struct{}

func (mailboxSuspensionsAPI) ListSuspensions() ([]webui.MailboxSuspensionRow, error) {
	rows, err := listMailboxSuspensions()
	if err != nil {
		return nil, err
	}
	out := make([]webui.MailboxSuspensionRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, webui.MailboxSuspensionRow{MailboxSuspension: r.MailboxSuspension, Active: r.Active, StatusUnknown: r.StatusUnknown})
	}
	return out, nil
}

func (mailboxSuspensionsAPI) ReleaseSuspension(id, actor string, falseAlarm bool) error {
	err := releaseMailboxSuspension(id, actor, falseAlarm)
	if errors.Is(err, errSuspensionAlreadyReleased) {
		return webui.ErrSuspensionReleased
	}
	return err
}
