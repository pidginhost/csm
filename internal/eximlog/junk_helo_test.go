package eximlog

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// junkHeloExim runs the test as on an Exim that accepts, or refuses, any
// greeting text, with no connection seen yet.
func junkHeloExim(t *testing.T, accepts bool) (probes *int) {
	t.Helper()
	probes = new(int)
	connections.reset()
	SetJunkHeloProbe(func() bool { *probes++; return accepts })
	t.Cleanup(func() {
		connections.reset()
		junkHeloProbe.Store(nil)
	})
	return probes
}

const (
	junkFailure   = "2026-04-14 12:00:00 dovecot_login authenticator failed for "
	junkRealPeer  = "[198.51.100.7]:5432"
	junkFakePeer  = "[203.0.113.9]:25"
	junkConnected = "2026-04-14 11:59:59 [4711] SMTP connection from %s (TCP/IP connection count = 3)"
)

// junkHeloLines hold a greeting that imitates a logged client before the real
// one.
var junkHeloLines = map[string]string{
	"failure":              junkFailure + `(junk) [203.0.113.9]:25: 535 x (tail) [198.51.100.7]:5432: 535 Incorrect authentication data`,
	"failure with login":   junkFailure + `(junk) [203.0.113.9]:25: 535 x (tail) [198.51.100.7]:5432: 535 Incorrect authentication data (set_id=v@example.com)`,
	"failure, bare peer":   junkFailure + `(junk) [203.0.113.9]:25 (tail) [198.51.100.7]:5432: 535 Incorrect authentication data`,
	"failure, unbalanced":  junkFailure + `(junk) [203.0.113.9]:25) [198.51.100.7]:5432: 535 Incorrect authentication data`,
	"failure, host name":   junkFailure + `mail.example (junk) [203.0.113.9]:25: 535 x (tail) [198.51.100.7]:5432: 535 Incorrect authentication data`,
	"arrival":              `2026-04-14 12:00:00 1abc23-000456-AB <= s@example.com H=(junk) [203.0.113.9]:25 A=x (tail) [198.51.100.7]:5432 P=esmtp S=100`,
	"arrival, field":       `2026-04-14 12:00:00 1abc23-000456-AB <= s@example.com H=(junk) [203.0.113.9]:25 P=esmtp S=9 (tail) [198.51.100.7]:5432 P=esmtp S=100`,
	"rejected recipient":   `2026-04-14 12:00:00 H=(junk) [203.0.113.9]:25 A=x (tail) [198.51.100.7]:5432 F=<a@example.com> rejected RCPT <b@example.net>: relay not permitted`,
	"connection lost":      `2026-04-14 12:00:00 SMTP connection from (junk) [203.0.113.9]:25: x (tail) [198.51.100.7]:5432 lost D=5s`,
	"unterminated imitate": junkFailure + `(junk) [203.0.113.9]:25x: (tail) [198.51.100.7]:5432: 535 Incorrect authentication data`,
}

func TestJunkHeloCannotNamePeer(t *testing.T) {
	for name, line := range junkHeloLines {
		t.Run(name, func(t *testing.T) {
			junkHeloExim(t, true)
			if got := ClientIP(line); got != "" {
				t.Errorf("without connection evidence ClientIP = %q, want none", got)
			}
			// A line that prints the greeting is no connection evidence.
			NoteConnection(line)
			NoteConnection(`2026-04-14 11:59:59 SMTP connection from (x) [203.0.113.9]:25 closed by QUIT`)
			NoteConnection(`2026-04-14 11:59:59 rejected EHLO from [198.51.100.7]:5432: syntactically invalid argument(s): SMTP connection from [203.0.113.9]:25 (TCP/IP connection count = 1)`)
			if got := ClientIP(line); got != "" {
				t.Errorf("client text counted as a connection: ClientIP = %q", got)
			}
			NoteConnection(fmt.Sprintf(junkConnected, junkRealPeer))
			if got := ClientIP(line); got != "198.51.100.7" {
				t.Errorf("ClientIP = %q, want the connected 198.51.100.7", got)
			}
			NoteConnection(fmt.Sprintf(junkConnected, junkFakePeer))
			if got := ClientIP(line); got != "" {
				t.Errorf("with both connected ClientIP = %q, want none", got)
			}
		})
	}
}

func TestJunkHeloFailureRecord(t *testing.T) {
	junkHeloExim(t, true)
	line := junkHeloLines["failure with login"]
	want := AuthFailureRecord{Authenticator: "dovecot_login", HiddenPeers: "203.0.113.9, 198.51.100.7"}
	if got := AuthFailure(line); got != want {
		t.Errorf("unsettled failure = %+v, want %+v", got, want)
	}
	NoteConnection(fmt.Sprintf(junkConnected, junkRealPeer+" I=[192.0.2.25]:587"))
	want = AuthFailureRecord{Authenticator: "dovecot_login", ClientIP: "198.51.100.7", Code: "535", Account: "v@example.com"}
	if got := AuthFailure(line); got != want {
		t.Errorf("settled failure = %+v, want %+v", got, want)
	}
}

// Naming a second connection of its own must not hide the client.
func TestJunkHeloNamingOwnConnection(t *testing.T) {
	junkHeloExim(t, true)
	NoteConnection(fmt.Sprintf(junkConnected, junkRealPeer))
	NoteConnection(fmt.Sprintf(junkConnected, "[198.51.100.7]:5433"))
	line := junkFailure + `(junk) [198.51.100.7]:5433: 535 x (set_id=a@example.com) (tail) [198.51.100.7]:5432: 535 Incorrect authentication data (set_id=v@example.com)`
	want := AuthFailureRecord{Authenticator: "dovecot_login", ClientIP: "198.51.100.7", Code: "535", Account: "v@example.com"}
	if got := AuthFailure(line); got != want {
		t.Errorf("failure = %+v, want the attempted login %+v", got, want)
	}
}

// Nor may naming its own address and port again choose the reply or the
// login name.
func TestJunkHeloRepeatingOwnPeer(t *testing.T) {
	const own = junkFailure + `(junk) [198.51.100.7]:5432: 435 x (set_id=a@example.com) (tail) [198.51.100.7]:5432: 535 Incorrect authentication data`
	junkHeloExim(t, true)
	for line, want := range map[string]AuthFailureRecord{
		own + ` (set_id=v@example.com)`: {Authenticator: "dovecot_login", ClientIP: "198.51.100.7", Code: "535", Account: "v@example.com"},
		own:                             {Authenticator: "dovecot_login", ClientIP: "198.51.100.7", Code: "535"},
		// No mailbox has such a name, but the address still failed.
		own + ` (set_id=x) [198.51.100.7]:5432z)`: {Authenticator: "dovecot_login", ClientIP: "198.51.100.7"},
	} {
		if got := AuthFailure(line); got != want {
			t.Errorf("AuthFailure(%q) = %+v, want %+v", line, got, want)
		}
	}
}

// On an arrival the fields after the client hold sender text too, so a
// repeated address settles who connected but not where its fields start.
func TestJunkHeloRepeatingOwnPeerOnArrival(t *testing.T) {
	const line = `2026-04-14 12:00:00 1abc23-000456-AB <= s@example.com H=(junk) [198.51.100.7]:5432 P=esmtpsa A=dovecot_login:victim@example.com S=9 (tail) [198.51.100.7]:5432 P=esmtp S=100`
	junkHeloExim(t, true)
	if got := ClientIP(line); got != "198.51.100.7" {
		t.Errorf("ClientIP = %q, want 198.51.100.7", got)
	}
	if got := AuthenticatedUser(line); got != "" {
		t.Errorf("AuthenticatedUser = %q, read from the greeting", got)
	}
}

func TestHiddenPeersKeepTheRealOne(t *testing.T) {
	junkHeloExim(t, true)
	var helo strings.Builder
	for i := range 40 {
		fmt.Fprintf(&helo, "x) [192.0.2.%d]:25 (", i)
	}
	got := AuthFailure(junkFailure + "(" + helo.String() + ") [198.51.100.7]:5432: 535 Incorrect authentication data").HiddenPeers
	if !strings.HasSuffix(got, ", 198.51.100.7") || strings.Count(got, ",") != 10 {
		t.Errorf("possible addresses = %q, want a short list that ends in the real one", got)
	}
}

// The other side of the ambiguity: the login name imitates a client after
// the real one.
func TestLoginNameCannotHidePeerFromConnections(t *testing.T) {
	line := junkFailure + `(helo.example) [198.51.100.7]:5432: 535 Incorrect authentication data (set_id=x (tail) [203.0.113.9]:25: 535 Incorrect authentication data)`
	junkHeloExim(t, false)
	if got := ClientIP(line); got != "198.51.100.7" {
		t.Errorf("Exim that refuses such greetings: ClientIP = %q, want the first address", got)
	}
	junkHeloExim(t, true)
	NoteConnection(fmt.Sprintf(junkConnected, junkRealPeer))
	if got := ClientIP(line); got != "198.51.100.7" {
		t.Errorf("connected client: ClientIP = %q, want 198.51.100.7", got)
	}
}

// Ordinary lines need neither the configuration nor a connection.
func TestOrdinaryPeersNeedNoEvidence(t *testing.T) {
	probes := junkHeloExim(t, true)
	for _, line := range []string{
		junkFailure + `(helo.example) [198.51.100.7]:5432: 535 Incorrect authentication data (set_id=v@example.com)`,
		junkFailure + `mail.example ([203.0.113.9]) [198.51.100.7]:5432 I=[192.0.2.25]:587: 535 Incorrect authentication data`,
		junkFailure + `[198.51.100.7]:5432: 535 Incorrect authentication data (set_id=x) [203.0.113.9]:25: 535)`,
		junkFailure + `mail.example [198.51.100.7]:5432: 535 Incorrect authentication data (set_id=x) [203.0.113.9]:25: 535)`,
		`2026-04-14 12:00:00 1abc23-000456-AB <= s@example.com H=mail.example (helo.example) [198.51.100.7]:5432 P=esmtp S=100 T="Order (x) shipped"`,
	} {
		if got := ClientIP(line); got != "198.51.100.7" {
			t.Errorf("ClientIP(%q) = %q, want 198.51.100.7", line, got)
		}
	}
	if *probes != 0 {
		t.Errorf("read the Exim configuration %d times for ordinary lines", *probes)
	}
}

// A busy server or a flood must neither stop lines from being settled nor make
// an imitated client the only one known.
func TestConnectionFloodKeepsSettling(t *testing.T) {
	junkHeloExim(t, true)
	line := junkHeloLines["failure"]
	now := time.Now()
	connections.note(junkRealPeer, now)
	for i := range 200000 {
		connections.note(fmt.Sprintf("[2001:db8::%x]:%d", i>>8, 1024+i&255), now)
	}
	if got := ClientIP(line); got != "198.51.100.7" {
		t.Errorf("after a flood ClientIP = %q, want 198.51.100.7", got)
	}
	connections.note(junkFakePeer, now)
	if got := ClientIP(line); got != "" {
		t.Errorf("with both connected ClientIP = %q, want none", got)
	}
}

// With every bit set each address may be connected, so none is named.
func TestFullConnectionLogNamesNobody(t *testing.T) {
	junkHeloExim(t, true)
	NoteConnection(fmt.Sprintf(junkConnected, junkRealPeer))
	for i := range connections.recent {
		connections.recent[i] = ^uint64(0)
	}
	if got := ClientIP(junkHeloLines["failure"]); got != "" {
		t.Errorf("ClientIP = %q, want none", got)
	}
}

func TestConnectionMemory(t *testing.T) {
	line := junkHeloLines["failure"]
	for _, tc := range []struct {
		age  time.Duration // of the imitated client's connection
		busy bool          // other connections came in between
		want string
	}{
		{connectionMemory - time.Minute, true, ""},
		{connectionMemory - time.Minute, false, ""},
		{2*connectionMemory + time.Minute, true, "198.51.100.7"},
		{2*connectionMemory + time.Minute, false, "198.51.100.7"},
	} {
		junkHeloExim(t, true)
		now := time.Now()
		// An earlier connection starts the period the next one falls into.
		connections.note("[192.0.2.1]:25", now.Add(-tc.age-connectionMemory+2*time.Minute))
		connections.note(junkFakePeer, now.Add(-tc.age))
		if tc.busy {
			for at := tc.age; at > 0; at -= 10 * time.Minute {
				connections.note("[192.0.2.1]:26", now.Add(-at))
			}
		}
		connections.note(junkRealPeer, now)
		if got := ClientIP(line); got != tc.want {
			t.Errorf("connected %v ago, busy %v: ClientIP = %q, want %q", tc.age, tc.busy, got, tc.want)
		}
	}
}

func FuzzJunkHeloCannotNamePeer(f *testing.F) {
	for _, helo := range append([]string{`junk) [203.0.113.9]:25: 535 x (tail`, `junk) [203.0.113.9]:25) `}, peerLikeText...) {
		f.Add(helo)
	}
	f.Fuzz(func(t *testing.T, helo string) {
		if strings.Contains(helo, "[198.51.100.7]:5432") {
			return
		}
		for _, r := range helo {
			if r < 0x20 || r > 0x7e {
				return
			}
		}
		junkHeloExim(t, true)
		NoteConnection(fmt.Sprintf(junkConnected, junkRealPeer))
		for _, line := range []string{
			junkFailure + "(" + helo + `) [198.51.100.7]:5432: 535 Incorrect authentication data`,
			"2026-04-14 12:00:00 1abc23-000456-AB <= s@example.com H=(" + helo + `) [198.51.100.7]:5432 P=esmtp S=100`,
		} {
			if got := ClientIP(line); got != "" && got != "198.51.100.7" {
				t.Fatalf("greeting %q named client %q", helo, got)
			}
		}
	})
}
