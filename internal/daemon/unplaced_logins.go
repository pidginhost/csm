package daemon

import (
	"slices"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/store"
)

// unplacedLogins are mailbox logins that came while the GeoIP databases could
// not be asked. The login history misses them until settleUnplacedLogins
// judges them, so without this record a later send from the same country would
// look like one nobody had logged in from.
var unplacedLogins loginNotes

// unplacedLoginInterval is how often the noted logins are tried again.
const unplacedLoginInterval = time.Minute

// maxUnplacedLogins bounds the notes; the oldest goes first.
const maxUnplacedLogins = 10000

type loginNote struct{ mailbox, ip string }

type loginTimes struct {
	first, last time.Time
	webmail     time.Time
	replayed    time.Time // the last login read in a replay at start
	tooOld      time.Time // the last one that was too old to be evidence then
}

type loginNotes struct {
	mu sync.Mutex
	at map[loginNote]loginTimes
}

func (l *loginNotes) add(user, ip string, at time.Time, webmail bool) {
	note := loginNote{mailbox: store.MailboxEvidenceKey(user), ip: ip}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.at == nil {
		l.at = make(map[loginNote]loginTimes)
	}
	// Each login explains a full history window of sends. Keep the
	// beginning for buffered sends and never bridge a gap between windows.
	const window = geoHistoryMaxAge * time.Second
	seen := l.at[note]
	switch {
	case seen.first.IsZero() || at.Sub(seen.last) > window:
		seen = loginTimes{first: at, last: at}
	case seen.first.Sub(at) > window:
		return
	case at.Before(seen.first):
		seen.first = at
	case at.After(seen.last):
		seen.last = at
	}
	if webmail && at.After(seen.webmail) {
		seen.webmail = at
	}
	if logReplaying() && at.After(seen.replayed) {
		seen.replayed = at
	}
	if replayTooOldToAct(at) && at.After(seen.tooOld) {
		seen.tooOld = at
	}
	l.at[note] = seen
	if len(l.at) <= maxUnplacedLogins {
		return
	}
	oldest := note
	for n, t := range l.at {
		if t.last.Before(l.at[oldest].last) {
			oldest = n
		}
	}
	delete(l.at, oldest)
}

// superseded reports whether an unplaced webmail login invalidated the
// origin a login from ip at that time gave, even when the older login's line
// arrived later. A note of that same login does not.
func (l *loginNotes) superseded(user, ip string, at time.Time) bool {
	mailbox := store.MailboxEvidenceKey(user)
	l.mu.Lock()
	defer l.mu.Unlock()
	for n, t := range l.at {
		if n.mailbox == mailbox && !t.webmail.IsZero() && !t.webmail.Before(at) && (n.ip != ip || !t.webmail.Equal(at)) {
			return true
		}
	}
	return false
}

// explain reports whether one of user's unplaced logins before at was from
// country, or still cannot be placed.
func (l *loginNotes) explain(user, country string, at time.Time) bool {
	mailbox := store.MailboxEvidenceKey(user)
	var ips []string
	l.mu.Lock()
	for n, t := range l.at {
		if n.mailbox == mailbox && !t.first.After(at) && at.Sub(t.last) <= geoHistoryMaxAge*time.Second {
			ips = append(ips, n.ip)
		}
	}
	l.mu.Unlock()
	for i, answer := range geoLookupAll(ips) {
		if info, _ := mailboxPlace(ips[i], answer); info.Unavailable || info.Country == country {
			return true
		}
	}
	return false
}

// byMailbox copies the notes, grouped by mailbox.
func (l *loginNotes) byMailbox() map[string]map[string]loginTimes {
	l.mu.Lock()
	defer l.mu.Unlock()
	mailboxes := make(map[string]map[string]loginTimes)
	for n, t := range l.at {
		if mailboxes[n.mailbox] == nil {
			mailboxes[n.mailbox] = make(map[string]loginTimes)
		}
		mailboxes[n.mailbox][n.ip] = t
	}
	return mailboxes
}

// settled drops the judged notes of a mailbox. One that took another login
// meanwhile stays.
func (l *loginNotes) settled(mailbox string, judged map[string]loginTimes) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, t := range judged {
		if n := (loginNote{mailbox, ip}); l.at[n] == t {
			delete(l.at, n)
		}
	}
}

// settleUnplacedLogins judges the noted logins at the time they came, once the
// databases answer again. A note stays until its login is in the history, so
// it explains sends without a gap.
func settleUnplacedLogins(cfg *config.Config) []alert.Finding {
	// During a replay the clock is that of the line being read.
	if store.Global() == nil || logReplaying() {
		return nil
	}
	var findings []alert.Finding
	for mailbox, notes := range unplacedLogins.byMailbox() {
		ips := sortedKeys(notes)
		answers := geoLookupAll(ips)
		// The order of a mailbox's logins matters, so they wait for each other.
		if slices.ContainsFunc(answers, func(i geoip.Info) bool { return i.Unavailable }) {
			return findings
		}
		type placed struct {
			mailboxLogin
			answer   geoip.Info
			replayed bool
		}
		var logins []placed
		// shortcut: repeated logins from one address count as at most three,
		// so a mailbox with few logins learns slower. Count them if that hides
		// a new country.
		for i, ip := range ips {
			t := notes[ip]
			times := []time.Time{t.first, t.last}
			if !t.webmail.IsZero() {
				times = append(times, t.webmail)
			}
			slices.SortFunc(times, time.Time.Compare)
			for _, at := range slices.CompactFunc(times, time.Time.Equal) {
				logins = append(logins, placed{mailboxLogin{user: mailbox, ip: ip, at: at, webmail: at.Equal(t.webmail),
					record: true, noticeOnly: !at.After(t.tooOld)}, answers[i], !at.After(t.replayed)})
			}
		}
		slices.SortStableFunc(logins, func(a, b placed) int { return a.at.Compare(b.at) })
		for _, l := range logins {
			info, network := mailboxPlace(l.ip, l.answer)
			got := judgeMailboxLogin(cfg, l.mailboxLogin, info, network)
			if l.replayed {
				producer := checkpolicy.ProducerMailLog
				if l.webmail {
					producer = "" // as its log watcher has none
				}
				for i := range got {
					markReplayed(&got[i], producer, l.at)
				}
			}
			findings = append(findings, got...)
		}
		unplacedLogins.settled(mailbox, notes)
	}
	return findings
}

func (d *Daemon) runUnplacedLogins() {
	defer d.wg.Done()
	ticker := time.NewTicker(unplacedLoginInterval)
	defer ticker.Stop()
	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			d.enqueueScanAlerts(settleUnplacedLogins(d.currentCfg()), "mailbox login")
		}
	}
}
