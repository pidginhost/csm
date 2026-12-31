package daemon

import (
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

// unplacedLogins are mailbox logins that came while the GeoIP databases could
// not be asked. The login history misses them, so without this record a later
// send from the same country would look like one nobody had logged in from.
var unplacedLogins loginNotes

// maxUnplacedLogins bounds the notes; the oldest goes first.
const maxUnplacedLogins = 10000

type loginNote struct{ mailbox, ip string }

type loginTimes struct {
	first, last time.Time
	webmail     time.Time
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

// superseded reports whether an unplaced webmail login invalidated an
// origin, even when the older login's line arrived later.
func (l *loginNotes) superseded(user string, at time.Time) bool {
	mailbox := store.MailboxEvidenceKey(user)
	l.mu.Lock()
	defer l.mu.Unlock()
	for n, t := range l.at {
		if n.mailbox == mailbox && !t.webmail.IsZero() && !t.webmail.Before(at) {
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
