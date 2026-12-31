package daemon

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/eximlog"
	"github.com/pidginhost/csm/internal/store"
)

// --- Authenticated sender profile ---------------------------------------
//
// A stolen mailbox password is used politely: well under any global rate
// limit, from residential addresses with no cloud PTR, with each message to
// a different victim. What gives it away is the mailbox's own history. The
// owner sends from one or two addresses a day in one country to a stable set
// of correspondents; the thief rotates addresses per message, appears from a
// country the mailbox never sent from, or mails more distinct recipients in a
// day than the owner does in a month. Credential checkers that validate a
// stolen password send one probe each from several countries within minutes.
//
// Each authenticated arrival updates a rolling one-hour window in memory and
// the mailbox's per-day record in the store. Thresholds are the larger of a
// floor and twice the mailbox's own prior maximum, so a busy shared mailbox
// earns a higher bar than a one-person box. Address blocking is deliberately
// not used: the sources rotate and may include the owner's own address, so a
// Critical finding suspends the mailbox instead.

const (
	senderHourWindow       = time.Hour
	senderMinCountriesHour = 3  // distinct source countries in one hour; no traveller reaches it
	senderIPFloorHour      = 4  // distinct source addresses in one hour
	senderIPFloorDay       = 6  // distinct source addresses in one UTC day
	senderRcptFloorDay     = 50 // distinct recipients in one UTC day, each in its own message
	senderBaselineDays     = 14 // prior days that form the mailbox's own maxima
	senderBaselineMinDays  = 3  // prior active days before an unseen country counts as new
	// senderCountryMemoryDays keeps a monthly sender's country known across
	// two cycles; the volume maxima still use senderBaselineDays.
	senderCountryMemoryDays = 62
	senderDedupCooldown     = time.Hour
	senderMaxHourEvents     = 1024
	senderFlushInterval     = time.Minute
	senderMaxDaySet         = 512 // per-day cap on distinct addresses and recipients kept
)

type senderEvent struct {
	at time.Time
	ip string
}

type senderWindow struct {
	mu            sync.Mutex
	replay        mailReplay
	events        []senderEvent
	firedAt       time.Time
	firedSeverity alert.Severity
	response      *sendResponse
	lastEvent     time.Time
	countries     map[string]time.Time
	profile       store.SenderProfile
	baseline      senderBaselineStats
	dayKey        string
	db            *store.DB
	loaded        bool
	dirty         bool
	loadAfter     time.Time
}

// senderWindows holds the rolling hour per authenticated mailbox.
var senderWindows sync.Map // map[string]*senderWindow

func lockSenderWindow(user string, now time.Time) *senderWindow {
	for {
		val, _ := senderWindows.LoadOrStore(user, &senderWindow{lastEvent: now})
		w := val.(*senderWindow)
		w.mu.Lock()
		// Re-check under the lock so an eviction sweep cannot delete the
		// entry between the load and the update.
		if current, ok := senderWindows.Load(user); ok && current == val {
			return w
		}
		w.mu.Unlock()
	}
}

type senderBaselineStats struct {
	activeDays    int
	maxHourIPs    int
	maxDayIPs     int
	maxRecipients int
	countries     map[string]bool
}

// senderBaseline summarises the prior days inside the baseline window.
func senderBaseline(p store.SenderProfile, now time.Time) senderBaselineStats {
	b := senderBaselineStats{countries: map[string]bool{}}
	today := senderDayKey(now)
	oldest, oldestCountry := senderHistoryCutoffs(now)
	if accepted := p.FalseAlarm; accepted != nil && accepted.Day == today {
		b.maxHourIPs, b.maxDayIPs, b.maxRecipients = accepted.MaxHourIPs, accepted.DayIPs, accepted.Recipients
		for _, c := range accepted.Countries {
			b.countries[c] = true
		}
	}
	for country, last := range p.Countries {
		if last >= oldestCountry && last < today {
			b.countries[country] = true
		}
	}
	for key, d := range p.Days {
		if d == nil || key >= today || key < oldest {
			continue
		}
		b.activeDays++
		b.maxHourIPs = max(b.maxHourIPs, d.MaxHourIPs)
		b.maxDayIPs = max(b.maxDayIPs, len(d.IPs))
		b.maxRecipients = max(b.maxRecipients, len(d.Recipients))
		for _, c := range d.Countries {
			b.countries[c] = true
		}
	}
	return b
}

func senderDayKey(t time.Time) string { return t.UTC().Format("2006-01-02") }

func senderHistoryCutoffs(now time.Time) (oldest, oldestCountry string) {
	utc := now.UTC()
	return senderDayKey(utc.AddDate(0, 0, -senderBaselineDays)), senderDayKey(utc.AddDate(0, 0, -senderCountryMemoryDays))
}

// senderThreshold is the floor or twice the mailbox's own maximum plus one,
// whichever is higher.
func senderThreshold(floor, own int) int {
	return max(floor, 2*own+1)
}

func addDistinct(set []string, v string, limit int) []string {
	if slices.Contains(set, v) || len(set) >= limit {
		return set
	}
	return append(set, v)
}

func countryTrusted(country string, trusted []string) bool {
	for _, tc := range trusted {
		if strings.EqualFold(country, tc) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

func recentSenderIPs(events []senderEvent, n int) []string {
	var ips []string
	for i := len(events) - 1; i >= 0 && len(ips) < n; i-- {
		ips = addDistinct(ips, events[i].ip, n)
	}
	return ips
}

// observeEximSend resolves the origin once for both the profile and the
// ledger. Each ledger observation runs after the profile releases its lock.
func observeEximSend(line string, cfg *config.Config, now time.Time) []alert.Finding {
	user, ip, ok := authenticatedSend(line)
	if !ok {
		return nil
	}
	at, _ := eximlog.LineTime(line, now.Location()) // authenticatedSend validated the arrival prefix
	findings := settleBeforeSend(cfg, user, at)
	country, network, login := sendCountry(cfg, user, ip, at)
	recipients := eximlog.Recipients(line)
	if ip != "" && !isHighVolumeSender(user, cfg.EmailProtection.HighVolumeSenders) {
		detection := senderProfileAtCountry(cfg, user, ip, country, recipients, now)
		detection.respond(cfg, now)
		findings = append(findings, detection.findings...)
	}
	if network != "" {
		networkAt := at
		if networkAt.After(now) {
			networkAt = now
		}
		findings = append(findings, observeSendNetwork(user, ip, network, networkAt)...)
	} else {
		findings = append(findings, observeSendCountry(cfg, user, ip, country, login, at)...)
	}
	findings = append(findings, observeBulkRecipients(cfg, user, recipients, at)...)
	id, sender, _ := eximlog.Arrival(line)
	authSends.note(id, store.MailboxEvidenceKey(user))
	return append(findings, observeForgedSender(cfg, user, sender, at)...)
}

// authenticatedSend reads the login and client address of an authenticated
// Exim arrival.
func authenticatedSend(line string) (user, ip string, ok bool) {
	if !strings.Contains(line, " <= ") || !strings.Contains(line, "A=dovecot_") {
		return "", "", false
	}
	user = extractAuthUser(line)
	if user == "" {
		return "", "", false
	}
	ip = eximlog.ClientIP(line)
	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String()
	}
	return user, ip, true
}

// webmailSendWindow is how long after a webmail login the mailbox's
// loopback sends are placed in that login's country.
const webmailSendWindow = 2 * time.Hour

// sendCountry places an authenticated send. Webmail submits over loopback,
// so a loopback send takes the country of the mailbox's recent webmail
// login, which it also returns. network names the kind of network a direct
// send came through when it hides the country.
func sendCountry(cfg *config.Config, user, ip string, now time.Time) (country, network string, login *store.WebmailLogin) {
	if ip == "" {
		return "", "", nil
	}
	if parsed := net.ParseIP(ip); parsed != nil && parsed.IsLoopback() {
		db := store.Global()
		if db == nil {
			return "", "", nil
		}
		h, _ := db.GetGeoHistory(user)
		// An outage note can appear and retire during the network check.
		// Check a replacement once. If it keeps changing, leave the send
		// unlocated rather than borrowing an unchecked session.
		for range 2 {
			origin := h.Webmail
			if origin == nil || now.Before(origin.At) || now.Sub(origin.At) > webmailSendWindow {
				break
			}
			// The login may predate a network database update or an upgrade.
			info, gateway := mailboxLocation(origin.IP)
			// A note retires only after the history changes. Check the
			// history last so the replacement cannot slip between reads.
			newer := unplacedLogins.superseded(user, origin.IP, origin.At)
			h, _ = db.GetGeoHistory(user)
			if h.Webmail == nil || h.Webmail.IP != origin.IP || !h.Webmail.At.Equal(origin.At) {
				continue
			}
			if gateway != "" || info.Unavailable || newer {
				break
			}
			return h.Webmail.Country, "", h.Webmail
		}
		return "", "", nil
	}
	if skipSourceAddress(ip) || isInfraIPDaemon(ip, cfg.InfraIPs) {
		return "", "", nil
	}
	info, network := mailboxLocation(ip)
	return info.Country, network, nil
}

// observeSendCountry records an authenticated send from a country new for
// the mailbox as compromise evidence. A direct send is judged against the
// mailbox's login history; a webmail send inherits its login's verdict. Only
// a direct send counts as sent from a new country: like a device that logged
// in there first, webmail shows no more than its login did.
func observeSendCountry(cfg *config.Config, user, ip, country string, webmail *store.WebmailLogin, now time.Time) []alert.Finding {
	if country == "" || countryTrusted(country, cfg.Suppressions.TrustedCountries) {
		return nil
	}
	var detail string
	var since time.Time
	source := ip
	if webmail != nil {
		if !webmail.New {
			return nil
		}
		source, since = webmail.IP, webmail.At
		detail = fmt.Sprintf("webmail send from %s (login from %s)", country, webmail.IP)
	} else {
		db := store.Global()
		if db == nil {
			return nil
		}
		h, _ := db.GetGeoHistory(user)
		if h.LoginCount < geoMinLoginCount || loginBeforeSend(h, country, now) || unplacedLogins.explain(user, country, now) {
			return nil
		}
		detail = fmt.Sprintf("authenticated send from %s (%s)", country, ip)
	}
	mailbox, domain, _ := splitMailAccount(user)
	summary := []alert.Finding{{
		Severity:  alert.High,
		Check:     "email_suspicious_geo",
		Message:   fmt.Sprintf("Suspicious email for %s: %s", user, detail),
		SourceIP:  source,
		Mailbox:   mailbox,
		Domain:    domain,
		Timestamp: now,
	}}
	stampMailAccountOwner(summary, user)
	return observeMailboxSignal(cfg, user, mailboxSignal{
		kind: signalNewCountry, key: country, at: now, send: webmail == nil, webmailSend: webmail != nil,
		since: since, detail: detail, summary: summary[0],
	})
}

// senderProfileObserve judges one authenticated send by user against the
// mailbox's own history. ip is the client address, or "" for a local
// submission, which counts toward volume and recipients but adds no address
// or country.
func senderProfileObserve(cfg *config.Config, user, ip string, recipients []string, now time.Time) (detection sendDetection) {
	if user == "" || isHighVolumeSender(user, cfg.EmailProtection.HighVolumeSenders) {
		return detection
	}
	country, _, _ := sendCountry(cfg, user, ip, now)
	return senderProfileAtCountry(cfg, user, ip, country, recipients, now)
}

func senderProfileAtCountry(cfg *config.Config, user, ip, country string, recipients []string, now time.Time) (detection sendDetection) {
	const check = "email_compromised_account"
	db := store.Global()

	// Registered before the unlock defer so owner I/O runs after it.
	defer func() { stampMailAccountOwner(detection.findings, user) }()
	unlock := lockMailResponse(evidenceAddressLock(activeMailBackend.name(), user))
	defer unlock()
	w := lockSenderWindow(user, now)
	defer w.mu.Unlock()

	if !w.loaded || w.db != db {
		var profile store.SenderProfile
		if db != nil {
			if now.Before(w.loadAfter) {
				return detection
			}
			var err error
			profile, err = db.GetSenderProfile(user)
			if err != nil {
				w.loadAfter = now.Add(senderFlushInterval)
				fmt.Fprintf(os.Stderr, "[%s] Warning: failed to load sender profile for %s: %v\n",
					now.Format("2006-01-02 15:04:05"), user, err)
				return detection
			}
		}
		w.profile = profile
		w.replay = mailReplay{}
		w.db, w.loaded, w.dayKey = db, true, ""
	}
	if logReplaying() && !detection.acceptReplay(&w.replay, user, now) {
		return detection
	}
	if w.profile.Days == nil {
		w.profile.Days = map[string]*store.SenderDay{}
	}
	// Concurrent readers can capture their timestamps in the opposite order
	// to acquiring this lock. Never move the cache's day or idle time back.
	if now.Before(w.lastEvent) {
		now = w.lastEvent
	}
	w.lastEvent = now
	w.observeSource(now, ip, country)
	hourIPs := len(w.events)
	hourCountries := w.countries

	today := senderDayKey(now)
	if w.dayKey != today {
		if accepted := w.profile.FalseAlarm; accepted != nil && accepted.Day < today {
			w.profile.FalseAlarm = nil
		}
		w.profile.Expire(senderHistoryCutoffs(now))
		w.baseline = senderBaseline(w.profile, now)
		w.dayKey = today
	}
	day := w.profile.Days[today]
	if day == nil {
		day = &store.SenderDay{}
		w.profile.Days[today] = day
	}
	updateSenderDay(day, ip, country, recipients, hourIPs)
	if accepted := w.profile.FalseAlarm; accepted != nil && accepted.Day == today {
		day = &accepted.Current
		updateSenderDay(day, ip, country, recipients, hourIPs)
	}
	w.dirty = true
	base := w.baseline

	var reasons []string
	if len(hourCountries) >= senderMinCountriesHour {
		reasons = append(reasons, fmt.Sprintf("sent from %d countries within an hour (%s)",
			len(hourCountries), strings.Join(sortedKeys(hourCountries), ", ")))
	}
	critical := len(reasons) > 0
	var churn []string
	if hourIPs >= senderThreshold(senderIPFloorHour, base.maxHourIPs) {
		churn = append(churn, fmt.Sprintf("sent from %d addresses within an hour (own history: at most %d)",
			hourIPs, base.maxHourIPs))
	}
	if len(day.IPs) >= senderThreshold(senderIPFloorDay, base.maxDayIPs) {
		churn = append(churn, fmt.Sprintf("sent from %d addresses today (own history: at most %d a day)",
			len(day.IPs), base.maxDayIPs))
	}
	if rcptThreshold := senderThreshold(senderRcptFloorDay, base.maxRecipients); len(day.SingleRecipients) >= rcptThreshold {
		churn = append(churn, fmt.Sprintf("mailed %d recipients individually today (own history: at most %d a day)",
			len(day.SingleRecipients), base.maxRecipients))
	}
	if len(churn) == 0 && !critical {
		return detection
	}
	reasons = append(reasons, churn...)
	if len(churn) > 0 && base.activeDays >= senderBaselineMinDays {
		for _, seenCountry := range day.Countries {
			if !base.countries[seenCountry] && !countryTrusted(seenCountry, cfg.Suppressions.TrustedCountries) {
				reasons = append(reasons, fmt.Sprintf("country %s not seen for this mailbox in %d days (known: %s)",
					seenCountry, senderCountryMemoryDays, strings.Join(sortedKeys(base.countries), ", ")))
				critical = true
				break
			}
		}
	}
	severity := alert.High
	if critical {
		severity = alert.Critical
	}

	// One finding per severity per cooldown; an escalation passes.
	if !w.firedAt.IsZero() && now.Sub(w.firedAt) < senderDedupCooldown && severity <= w.firedSeverity {
		if critical {
			detection.response = w.response
		}
		return detection
	}
	w.firedAt, w.firedSeverity = now, severity
	if critical {
		w.response = &sendResponse{subject: user, check: check, reason: "authenticated sends outside the mailbox's own source and recipient history"}
		detection.response = w.response
	}

	message := fmt.Sprintf("Email account %s: %s", user, strings.Join(reasons, "; "))
	if critical {
		message += " - credentials compromised"
	}
	details := fmt.Sprintf(
		"Authenticated SMTP submissions for %s:\n"+
			"  last hour: %d source addresses, %d countries\n"+
			"  today (UTC): %d messages, %d source addresses, %d recipients\n"+
			"  own history (%d active days of %d): at most %d addresses an hour, %d a day, %d recipients a day\n"+
			"  recent addresses: %s\n\n"+
			"The mailbox's own history sets the bar, so a shared or travelling mailbox is judged "+
			"against its habit rather than a global number. Source addresses are not blocked because "+
			"they rotate and may include the owner's own; a Critical finding suspends the mailbox's "+
			"logins and outgoing mail under the auto-response settings.",
		user, hourIPs, len(hourCountries),
		day.Sends, len(day.IPs), len(day.Recipients),
		base.activeDays, senderBaselineDays, base.maxHourIPs, base.maxDayIPs, base.maxRecipients,
		strings.Join(recentSenderIPs(w.events, 8), ", "))

	mailbox, domain, _ := splitMailAccount(user)
	detection.findings = []alert.Finding{{
		Severity:     severity,
		Check:        check,
		Message:      message,
		Details:      truncateDaemon(details, 900),
		Mailbox:      mailbox,
		Domain:       domain,
		Timestamp:    now,
		LoginAccount: user,
	}}
	return detection
}

func updateSenderDay(day *store.SenderDay, ip, country string, recipients []string, hourIPs int) {
	day.Sends++
	if ip != "" {
		day.IPs = addDistinct(day.IPs, ip, senderMaxDaySet)
	}
	if country != "" {
		day.Countries = addDistinct(day.Countries, country, senderMaxDaySet)
	}
	var messageRecipients []string
	for _, r := range recipients {
		r = strings.ToLower(r)
		day.Recipients = addDistinct(day.Recipients, r, senderMaxDaySet)
		// Only the distinction between one and multiple recipients matters.
		messageRecipients = addDistinct(messageRecipients, r, 2)
	}
	if len(messageRecipients) == 1 {
		day.SingleRecipients = addDistinct(day.SingleRecipients, messageRecipients[0], senderMaxDaySet)
	}
	day.MaxHourIPs = max(day.MaxHourIPs, hourIPs)
}

// A send can still require a mail response during the finding cooldown.
type sendDetection struct {
	findings []alert.Finding
	response *sendResponse
	replay   mailReplay
}

// Each Critical report owns its retry marker. It follows the window through
// concurrent sends, and a release or a new report discards it.
type sendResponse struct {
	subject, check, reason string
	muted                  atomic.Bool
}

// Call only after releasing the detector and address locks. A retry changes
// the mail server without feeding another finding to IP enforcement.
func (d sendDetection) respond(cfg *config.Config, at time.Time) bool {
	r := d.response
	if r == nil || replayTooOldToAct(at) {
		return false
	}
	c := mailboxCompromise{Subject: r.subject, Check: r.check, Reason: r.reason, Evidence: evidenceSending, At: at, replay: d.replay}
	var result mailResponseResult
	if len(d.findings) > 0 {
		result = c.respondToSend(cfg)
	} else {
		if !r.muted.Load() || !hostHasMailBackend() || c.muted() || !r.muted.CompareAndSwap(true, false) {
			return false
		}
		result = restrictCompromisedMail(cfg, c)
	}
	if errors.Is(result.err, errMailMuted) || result.record.OutgoingPending {
		r.muted.Store(true)
	}
	return result.stopped
}

func respondToMailboxCompromise(cfg *config.Config, authUser, check, reason string, at time.Time) {
	c := mailboxCompromise{Subject: authUser, Check: check, Reason: reason, Evidence: evidenceSending, At: at}
	c.respondToSend(cfg)
}

// respondToSend suspends the abused credential and marks its
// domain so rate alerts stay quiet while the response settles. The domain
// marker is correlation state, not an auto-response action, so it is kept
// even when the suspension is disabled or dry-run gated.
func (c mailboxCompromise) respondToSend(cfg *config.Config) (result mailResponseResult) {
	domain := extractDomainFromEmail(c.Subject)
	if domain == "" {
		return result
	}
	if hostHasMailBackend() {
		result = compromiseResponse(cfg, c)
	} else {
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: no mailbox suspension on this mail server; %s left active\n",
			time.Now().Format("2006-01-02 15:04:05"), c.Subject)
	}
	RecordCompromisedDomain(domain)
	return result
}

// The address lock excludes new sends until the release commits. Flushing
// leaves maintenance free to evict a clean window while the backend runs.
func prepareSenderRelease(db *store.DB, user string) (map[string]store.SenderProfile, []string, error) {
	if !strings.Contains(user, "@") {
		return nil, nil, nil
	}
	mailbox := store.MailboxEvidenceKey(user)
	var cached []string
	var flushErr error
	senderWindows.Range(func(key, val any) bool {
		name := key.(string)
		if store.MailboxEvidenceKey(name) != mailbox {
			return true
		}
		w := val.(*senderWindow)
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.db == db && !w.flush(name) {
			flushErr = fmt.Errorf("save sender profile for %s", name)
			return false
		}
		cached = append(cached, name)
		return true
	})
	if flushErr != nil {
		return nil, nil, flushErr
	}
	profiles, err := db.MailboxSenderProfiles(mailbox)
	return profiles, cached, err
}

// senderEvictWindow is how long a per-user window may stay idle before it is
// evicted: twice the rolling hour, so the dedup guard outlives the window.
const senderEvictWindow = 2 * senderHourWindow

// runSenderProfileMaintenance saves dirty profiles independently of mail
// throughput. Shutdown performs a final save after the log readers stop.
func runSenderProfileMaintenance(stopCh <-chan struct{}) {
	ticker := time.NewTicker(senderFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			flushSenderProfiles()
			evictSenderWindows(now)
		}
	}
}

func flushSenderProfiles() {
	senderWindows.Range(func(key, val any) bool {
		w := val.(*senderWindow)
		w.mu.Lock()
		w.flush(key.(string))
		w.mu.Unlock()
		return true
	})
}

// Caller holds mu through the save: clearing dirty must never erase a
// concurrent submission, and eviction must not discard an unsaved profile.
func (w *senderWindow) flush(user string) bool {
	if !w.dirty || w.db == nil {
		return true
	}
	// A window last used before midnight can be saved after the daily
	// sweep. Apply the same cutoffs, holding them through the write.
	senderHistoryPrune.RLock()
	defer senderHistoryPrune.RUnlock()
	if w.db == senderHistoryPrune.db {
		w.profile.Expire(senderHistoryPrune.oldest, senderHistoryPrune.oldestCountry)
	}
	if err := w.db.SetSenderProfile(user, w.profile); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: failed to save sender profile for %s: %v\n",
			time.Now().Format("2006-01-02 15:04:05"), user, err)
		return false
	}
	w.dirty = false
	return true
}

func evictSenderWindows(now time.Time) {
	cutoff := now.Add(-senderEvictWindow)
	senderWindows.Range(func(key, val any) bool {
		w := val.(*senderWindow)
		w.mu.Lock()
		if w.lastEvent.Before(cutoff) && w.flush(key.(string)) {
			senderWindows.CompareAndDelete(key, val)
		}
		w.mu.Unlock()
		return true
	})
	evictBulkRecipientWindows(now)
	pruneSenderHistory(now)
}

var senderHistoryPrune struct {
	sync.RWMutex
	db                    *store.DB
	day                   string
	oldest, oldestCountry string
}

func pruneSenderHistory(now time.Time) {
	db := store.Global()
	if db == nil {
		return
	}
	senderHistoryPrune.Lock()
	defer senderHistoryPrune.Unlock()
	today := senderDayKey(now)
	if senderHistoryPrune.db == db && senderHistoryPrune.day == today {
		return
	}
	oldest, oldestCountry := senderHistoryCutoffs(now)
	// A damaged row stays damaged, so it must not make the pass due again.
	profilesErr := db.PruneSenderProfiles(oldest, oldestCountry)
	if profilesErr != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: failed to expire sender history: %v\n",
			now.Format("2006-01-02 15:04:05"), profilesErr)
	}
	profilesDone := profilesErr == nil || errors.Is(profilesErr, store.ErrDamagedRow)
	if profilesDone {
		senderHistoryPrune.db, senderHistoryPrune.day = db, ""
		senderHistoryPrune.oldest, senderHistoryPrune.oldestCountry = oldest, oldestCountry
	}
	evidenceErr := pruneMailboxEvidence(db, now)
	if evidenceErr != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: failed to expire mailbox evidence: %v\n",
			now.Format("2006-01-02 15:04:05"), evidenceErr)
	}
	if profilesDone && (evidenceErr == nil || errors.Is(evidenceErr, store.ErrDamagedRow)) {
		senderHistoryPrune.day = today
	}
}

func (w *senderWindow) observeSource(now time.Time, ip, country string) {
	cutoff := now.Add(-senderHourWindow)
	kept := w.events[:0]
	for _, e := range w.events {
		if e.at.After(cutoff) && e.ip != ip {
			kept = append(kept, e)
		}
	}
	// Store the last observation of each source, so repeated sends cannot
	// fill the cap or displace another source's still-active evidence.
	if ip != "" {
		if len(kept) == senderMaxHourEvents {
			copy(kept, kept[1:])
			kept = kept[:len(kept)-1]
		}
		kept = append(kept, senderEvent{at: now, ip: ip})
	}
	w.events = kept
	if w.countries == nil {
		w.countries = make(map[string]time.Time)
	}
	for c, at := range w.countries {
		if !at.After(cutoff) {
			delete(w.countries, c)
		}
	}
	// Countries have their own clock: source-cap eviction must not erase
	// evidence of travel while that country is still inside the hour.
	if country != "" {
		w.countries[country] = now
	}
}
