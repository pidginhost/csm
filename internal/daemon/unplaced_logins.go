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

type loginNotes struct {
	mu sync.Mutex
	at map[loginNote]time.Time // the first login of each
}

func (l *loginNotes) add(user, ip string, at time.Time) {
	note := loginNote{mailbox: store.MailboxEvidenceKey(user), ip: ip}
	l.mu.Lock()
	defer l.mu.Unlock()
	if seen, ok := l.at[note]; ok && !at.Before(seen) {
		return
	}
	if l.at == nil {
		l.at = make(map[loginNote]time.Time)
	}
	l.at[note] = at
	if len(l.at) <= maxUnplacedLogins {
		return
	}
	oldest := note
	for n, t := range l.at {
		if t.Before(l.at[oldest]) {
			oldest = n
		}
	}
	delete(l.at, oldest)
}

// explain reports whether one of user's unplaced logins before at was from
// country, or still cannot be placed.
func (l *loginNotes) explain(user, country string, at time.Time) bool {
	mailbox := store.MailboxEvidenceKey(user)
	var ips []string
	l.mu.Lock()
	for n, t := range l.at {
		if n.mailbox == mailbox && !t.After(at) && at.Sub(t) <= geoHistoryMaxAge*time.Second {
			ips = append(ips, n.ip)
		}
	}
	l.mu.Unlock()
	for _, ip := range ips {
		if info, _ := mailboxLocation(ip); info.Unavailable || info.Country == country {
			return true
		}
	}
	return false
}
