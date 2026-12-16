package checks

import (
	"net/netip"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/maillog"
)

// haproxyUnit is the systemd unit every packaged haproxy runs in.
const haproxyUnit = "haproxy.service"

// haproxyUIDEvery is how long a looked up haproxy uid is kept, so a haproxy
// installed after the daemon started is read without a restart.
const haproxyUIDEvery = time.Minute

// Variables for tests.
var (
	haproxyClock     = time.Now
	lookupHAProxyUID = func() (uint32, bool) {
		u, err := user.Lookup("haproxy")
		if err != nil {
			return 0, false
		}
		id, err := strconv.ParseUint(u.Uid, 10, 32)
		return uint32(id), err == nil
	}
)

// HAProxyJournal selects haproxy's journal entries and returns the senders
// to trust: root, which its master and an unprivileged setup log as, and the
// haproxy user its workers switch to.
func HAProxyJournal() (units []string, senders func() []maillog.SenderRule) {
	var (
		mu    sync.Mutex
		next  time.Time
		rules []maillog.SenderRule
	)
	return []string{"haproxy"}, func() []maillog.SenderRule {
		mu.Lock()
		defer mu.Unlock()
		if now := haproxyClock(); rules == nil || !now.Before(next) {
			next = now.Add(haproxyUIDEvery)
			uids := []uint32{0}
			if uid, ok := lookupHAProxyUID(); ok {
				uids = append(uids, uid)
			}
			rules = []maillog.SenderRule{{Units: []string{"haproxy"}, UIDs: uids}}
		}
		return rules
	}
}

// HAProxyRequest reads the client, method and URI of a request haproxy logged
// with option httplog, httpslog or httplog clf, from a rendered journal line.
// The client is always the first field of the message: captured headers and
// the URI, which a client writes, come later and cannot supply it.
func HAProxyRequest(line string) (client netip.Addr, method, uri string, ok bool) {
	message, ok := haproxyMessage(line)
	if !ok {
		return netip.Addr{}, "", "", false
	}
	peer, rest, _ := strings.Cut(message, " ")
	if !strings.HasPrefix(rest, "- - [") {
		if !strings.HasPrefix(rest, "[") {
			return netip.Addr{}, "", "", false
		}
		// haproxy writes an IPv6 client without brackets: the port is what
		// follows the last colon.
		colon := strings.LastIndexByte(peer, ':')
		if colon < 0 {
			return netip.Addr{}, "", "", false
		}
		if _, err := strconv.ParseUint(peer[colon+1:], 10, 16); err != nil {
			return netip.Addr{}, "", "", false
		}
		peer = peer[:colon]
	}
	client, err := netip.ParseAddr(peer)
	if err != nil || client.Zone() != "" {
		return netip.Addr{}, "", "", false
	}
	// haproxy encodes quotes in captured headers, so the first quote opens
	// the request. A long request can lose its closing one.
	prefix, request, ok := strings.Cut(rest, `"`)
	if !ok || !strings.HasSuffix(prefix, " ") || strings.LastIndexByte(prefix, '{') > strings.LastIndexByte(prefix, '}') {
		return netip.Addr{}, "", "", false
	}
	request, _, _ = strings.Cut(request, `"`)
	method, request, _ = strings.Cut(request, " ")
	uri, _, _ = strings.Cut(request, " ")
	if method == "" || (uri == "" && method != "<BADREQ>") {
		return netip.Addr{}, "", "", false
	}
	return client.Unmap(), method, uri, true
}

// HAProxyUnreadHTTP reports whether line is what an HTTP frontend without
// option httplog writes for a connection: its client, but no request.
func HAProxyUnreadHTTP(line string) bool {
	message, ok := haproxyMessage(line)
	return ok && strings.HasPrefix(message, "Connect from ") && strings.HasSuffix(message, "/HTTP)")
}

// haproxyMessage cuts "<time> <program>[<pid>]: " off a rendered journal
// line. A line without the program name is refused: its first ": " would be
// text a client wrote.
func haproxyMessage(line string) (string, bool) {
	stamp, rest, _ := strings.Cut(line, " ")
	if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
		return "", false
	}
	program, message, ok := strings.Cut(rest, " ")
	tag, okTag := strings.CutSuffix(program, "]:")
	bracket := strings.LastIndexByte(tag, '[')
	if !ok || !okTag || bracket <= 0 {
		return "", false
	}
	if _, err := strconv.ParseUint(tag[bracket+1:], 10, 32); err != nil {
		return "", false
	}
	// journald removes the priority but keeps the RFC 5424 envelope.
	// Accept only haproxy's fixed layout with empty MSGID and structured
	// data. Searching for the end of arbitrary fields could shift the peer.
	if strings.HasPrefix(message, "1 ") {
		fields := strings.SplitN(message, " ", 8)
		if len(fields) != 8 || fields[2] == "" || fields[3] == "" || fields[5] != "-" || fields[6] != "-" {
			return "", false
		}
		if _, err := time.Parse(time.RFC3339Nano, fields[1]); err != nil {
			return "", false
		}
		if _, err := strconv.ParseUint(fields[4], 10, 32); err != nil {
			return "", false
		}
		message = fields[7]
	}
	return message, true
}
