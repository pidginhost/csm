package daemon

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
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

// Each pair keeps the first and last login and the most recent webmail
// origin. Keep the metadata with its line: buffered live records need not be
// newer than replayed records, and two sessions can have the same timestamp.
type loginTimes []*mailboxLogin

type loginNotes struct {
	mu    sync.Mutex
	at    map[string]map[string]loginTimes
	pairs int
	order uint64
}

func compareLogins(a, b *mailboxLogin) int {
	return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.order, b.order))
}

func (l *loginNotes) add(login mailboxLogin) {
	// Dovecot and webmail can return a slice of the entire log record.
	login.user = strings.Clone(login.user)
	mailbox, ip, at := store.MailboxEvidenceKey(login.user), login.ip, login.at
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.at == nil {
		l.at = make(map[string]map[string]loginTimes)
	}
	if l.at[mailbox] == nil {
		l.at[mailbox] = make(map[string]loginTimes)
	}
	const window = geoHistoryMaxAge * time.Second
	times := l.at[mailbox][ip]
	switch {
	case len(times) == 0:
		l.pairs++
	case at.Sub(times[len(times)-1].at) > window:
		times = nil // never bridge a gap between history windows
	case times[0].at.Sub(at) > window:
		return
	}
	l.order++
	login.order = l.order
	times = append(times, &login)
	slices.SortFunc(times, compareLogins)
	if len(times) > 3 {
		drop := 1
		if times[1].webmail && !times[2].webmail {
			drop = 2
		}
		times = slices.Delete(times, drop, drop+1)
	}
	l.at[mailbox][ip] = times
	if l.pairs <= maxUnplacedLogins {
		return
	}
	var oldest *mailboxLogin
	for _, notes := range l.at {
		for _, times := range notes {
			if last := times[len(times)-1]; oldest == nil || compareLogins(last, oldest) < 0 {
				oldest = last
			}
		}
	}
	l.dropPair(store.MailboxEvidenceKey(oldest.user), oldest.ip)
}

func (l *loginNotes) dropPair(mailbox, ip string) {
	delete(l.at[mailbox], ip)
	l.pairs--
	if len(l.at[mailbox]) == 0 {
		delete(l.at, mailbox)
	}
}

// A newer pending session invalidates even an origin read out of order.
func (l *loginNotes) superseded(user, ip string, at time.Time) bool {
	mailbox := store.MailboxEvidenceKey(user)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, times := range l.at[mailbox] {
		for _, t := range times {
			if t.webmail && (t.at.After(at) || t.ip != ip && t.at.Equal(at)) {
				return true
			}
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
	for ip, times := range l.at[mailbox] {
		if at.Sub(times[len(times)-1].at) > geoHistoryMaxAge*time.Second {
			continue
		}
		for _, t := range times {
			if t.at.After(at) {
				break
			}
			if t.place == nil {
				ips = append(ips, ip)
				break
			}
			if t.place.country == country {
				l.mu.Unlock()
				return true
			}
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

// Lookups run without locks. Re-read the notes before committing, since
// another reader may have placed the same login while the worker answered.
func (l *loginNotes) lookup(mailbox string, through time.Time) ([]string, map[string]*loginPlace) {
	l.mu.Lock()
	var mailboxes []string
	var pending map[string]*loginPlace
	collect := func(user string, notes map[string]loginTimes) {
		found := false
		for ip, times := range notes {
			for _, t := range times {
				if !through.IsZero() && t.at.After(through) {
					break
				}
				found = true
				if t.place == nil {
					if pending == nil {
						pending = make(map[string]*loginPlace)
					}
					pending[ip] = nil
					break
				}
			}
		}
		if found {
			mailboxes = append(mailboxes, user)
		}
	}
	if mailbox != "" {
		collect(mailbox, l.at[mailbox])
	} else {
		for user, notes := range l.at {
			collect(user, notes)
		}
	}
	l.mu.Unlock()
	if len(pending) != 0 {
		ips := sortedKeys(pending)
		for i, info := range geoLookupAll(ips) {
			pending[ips[i]] = placeOfLogin(mailboxPlace(ips[i], info))
		}
	}
	return mailboxes, pending
}

// The caller serializes writers for this mailbox. Remember each answer
// even if an earlier login is still waiting for its own.
func (l *loginNotes) pending(mailbox string, through time.Time, answers map[string]*loginPlace) []*mailboxLogin {
	l.mu.Lock()
	var pending []*mailboxLogin
	for _, times := range l.at[mailbox] {
		for _, t := range times {
			if !through.IsZero() && t.at.After(through) {
				break
			}
			if t.place == nil {
				t.place = answers[t.ip]
			}
			pending = append(pending, t)
		}
	}
	l.mu.Unlock()
	slices.SortFunc(pending, compareLogins)
	return pending
}

// Retire only the line just committed. Other logins from the same address
// still need a history write of their own.
func (l *loginNotes) settled(mailbox string, login *mailboxLogin) {
	l.mu.Lock()
	defer l.mu.Unlock()
	times := l.at[mailbox][login.ip]
	if len(times) == 0 || times[0] != login {
		return
	}
	if len(times) == 1 {
		l.dropPair(mailbox, login.ip)
	} else {
		l.at[mailbox][login.ip] = times[1:]
	}
}

// Serialize history writes with note removal for this mailbox only. The
// response lock on the address can be held for a minute, so use a separate
// key and release it before owner lookup or any response.
func commitLogins(db *store.DB, cfg *config.Config, mailbox string, through time.Time, answers map[string]*loginPlace, current *mailboxLogin) []alert.Finding {
	var reports []loginReport
	unlock := lockMailResponse("geo-login:" + mailbox)
	wait := current != nil && current.place == nil
	if !wait {
		for _, login := range unplacedLogins.pending(mailbox, through, answers) {
			if login.place == nil {
				wait = true
				break
			}
			report, saved := login.learn(db, cfg)
			if !saved {
				wait = true
				break
			}
			unplacedLogins.settled(mailbox, login)
			if report.novel || report.earlier || report.firstUse {
				reports = append(reports, report)
			}
		}
	}
	if current != nil {
		if wait && !current.at.IsZero() {
			unplacedLogins.add(*current)
			current.place = nil
		}
		report, _ := current.learn(db, cfg)
		reports = append(reports, report)
	}
	unlock()
	var findings []alert.Finding
	for _, report := range reports {
		findings = append(findings, report.findings(db, cfg)...)
	}
	return findings
}

func processMailboxLogins(db *store.DB, cfg *config.Config, login mailboxLogin) []alert.Finding {
	mailbox := store.MailboxEvidenceKey(login.user)
	var answers map[string]*loginPlace
	if login.place != nil && !login.at.IsZero() {
		_, answers = unplacedLogins.lookup(mailbox, login.at)
	}
	return commitLogins(db, cfg, mailbox, login.at, answers, &login)
}

func settleBeforeSend(cfg *config.Config, user string, at time.Time) []alert.Finding {
	db := store.Global()
	if db == nil {
		return nil
	}
	mailbox := store.MailboxEvidenceKey(user)
	mailboxes, answers := unplacedLogins.lookup(mailbox, at)
	if len(mailboxes) == 0 {
		return nil
	}
	return commitLogins(db, cfg, mailbox, at, answers, nil)
}

// Use one lookup budget for the pass. A missing answer delays only that
// mailbox and only from the first unresolved login onwards.
func settleUnplacedLogins(cfg *config.Config) []alert.Finding {
	db := store.Global()
	if db == nil || logReplaying() {
		return nil
	}
	mailboxes, answers := unplacedLogins.lookup("", time.Time{})
	var findings []alert.Finding
	for _, mailbox := range mailboxes {
		findings = append(findings, commitLogins(db, cfg, mailbox, time.Time{}, answers, nil)...)
	}
	return findings
}

func (d *Daemon) runUnplacedLogins() {
	defer d.wg.Done()
	d.waitLogsLive()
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
