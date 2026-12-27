package eximlog

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Exim logs a client as `name (HELO) [IP]:port`. By default it refuses a HELO
// with parentheses, so the first address after the greeting is the client and
// whatever follows is a login name or message text. With
// helo_accept_junk_hosts the greeting can hold a complete imitation of that
// record. The line cannot tell the two apart; the connection can, because
// Exim logs it before the client has sent anything.

const (
	// connectionMemory is how long a logged connection counts as open.
	// shortcut: a client connected for longer, or since before CSM started,
	// is unknown, so guessing the port of another client's live connection
	// names that client; track closed connections if Exim logs them safely.
	connectionMemory = 2 * time.Hour
	// maxConnections bounds the connections remembered in that time.
	maxConnections = 100000
)

var junkHeloProbe atomic.Pointer[func() bool]

// SetJunkHeloProbe installs the reader of the local Exim's greeting policy:
// whether it can log a greeting with parentheses. It must report true when it
// cannot tell. Without one, Exim's default applies.
func SetJunkHeloProbe(probe func() bool) { junkHeloProbe.Store(&probe) }

func acceptsJunkHelo() bool {
	probe := junkHeloProbe.Load()
	return probe != nil && (*probe)()
}

type connectionLog struct {
	mu   sync.Mutex
	seen map[string]time.Time
	// lost is when connections were last dropped to stay within bounds.
	lost time.Time
}

var connections connectionLog

func (c *connectionLog) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen, c.lost = nil, time.Time{}
}

func (c *connectionLog) note(peer string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.seen) >= maxConnections {
		for old, at := range c.seen {
			if now.Sub(at) > connectionMemory {
				delete(c.seen, old)
			}
		}
		if len(c.seen) >= maxConnections {
			// Dropping only some could leave an imitated client as the only
			// one of a line that is known.
			c.seen, c.lost = nil, now
		}
	}
	if c.seen == nil {
		c.seen = make(map[string]time.Time)
	}
	c.seen[peer] = now
}

// only returns the one peer with an open connection. Several connections of
// one address name it too.
func (c *connectionLog) only(peers []loggedPeer, now time.Time) *loggedPeer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.lost.IsZero() && now.Sub(c.lost) <= connectionMemory {
		return nil
	}
	var found *loggedPeer
	for _, p := range peers {
		if at, ok := c.seen[p.text]; !ok || now.Sub(at) > connectionMemory {
			continue
		}
		if found == nil {
			found = &p
			continue
		}
		if found.ip != p.ip {
			return nil
		}
		found.end, found.repeated = max(found.end, p.end), true
	}
	return found
}

// NoteConnection remembers the client of a line Exim logs for a connection
// before any greeting. Records that print the greeting are ignored.
func NoteConnection(line string) {
	_, text, ok := SplitPrefix(line, time.UTC)
	if !ok {
		return
	}
	text, ok = strings.CutPrefix(text, "SMTP connection from ")
	if !ok {
		return
	}
	if p, ok := peerAt(text, 0); ok {
		connections.note(p.text, time.Now())
	}
}

// loggedPeer is an address written as Exim writes a client's.
type loggedPeer struct {
	text string // "[IP]:port" as logged
	ip   string
	end  int // offset just past the last closing bracket
	// repeated is set when the client logged this address more than once, so
	// which copy is Exim's own depends on what else it could write.
	repeated bool
}

// peerAt reads the "[IP]:port" that starts at s[at].
func peerAt(s string, at int) (loggedPeer, bool) {
	const longest = len("[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]")
	if at >= len(s) || s[at] != '[' {
		return loggedPeer{}, false
	}
	n := strings.IndexByte(s[at:min(len(s), at+longest)], ']')
	if n < 0 {
		return loggedPeer{}, false
	}
	p := loggedPeer{ip: s[at+1 : at+n], end: at + n + 1}
	if net.ParseIP(p.ip) == nil {
		return loggedPeer{}, false
	}
	p.text = s[at : len(s)-len(withoutLoggedPort(s[p.end:]))]
	return p, true
}

// greetedPeers returns every distinct address in s that can be the client
// logged after a greeting, wherever the greeting ends.
func greetedPeers(s string) []loggedPeer {
	open := strings.IndexByte(s, '(')
	if open < 0 || strings.IndexByte(s[:open], '[') >= 0 {
		// No greeting comes before the first address.
		return nil
	}
	var peers []loggedPeer
	seen := make(map[string]int)
	for at := open; ; {
		n := strings.Index(s[at:], ") [")
		if n < 0 {
			return peers
		}
		at += n + len(") ")
		p, ok := peerAt(s, at)
		if !ok {
			continue
		}
		if i, ok := seen[p.text]; ok {
			peers[i].end, peers[i].repeated = p.end, true
			continue
		}
		seen[p.text] = len(peers)
		peers = append(peers, p)
	}
}

// settlePeer checks the client an H= or bare peer field s was read to name,
// whose address ends at end, against what the greeting may have imitated. It
// returns neither result when that reading stands, else the client, or the
// addresses it cannot choose between.
func settlePeer(s string, end int) (client *loggedPeer, hidden []loggedPeer) {
	peers := greetedPeers(s)
	if len(peers) == 0 || len(peers) == 1 && peers[0].end == end || !acceptsJunkHelo() {
		return nil, nil
	}
	if len(peers) == 1 {
		return &peers[0], nil
	}
	if client := connections.only(peers, time.Now()); client != nil {
		return client, nil
	}
	return nil, peers
}
