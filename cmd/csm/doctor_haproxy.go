package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/daemon"
	"github.com/pidginhost/csm/internal/maillog"
)

const (
	// haproxyDoctorEntries is how many of haproxy's newest entries doctor
	// reads.
	haproxyDoctorEntries = 200
	// accessLogDoctorTail is how much of the end of the access log it reads.
	accessLogDoctorTail = 64 << 10
)

// haproxyView is what doctor sees of haproxy and its log.
type haproxyView struct {
	host    checks.HAProxyHost
	journal bool
	// lines are haproxy's newest entries with a sender the daemon trusts.
	lines []maillog.Line
	err   error
	// dropped: journald rate limited haproxy within the last day.
	dropped bool
	// changed is when haproxy's configuration was last modified. Entries
	// older than it say nothing about the current settings.
	changed time.Time
}

// doctorAccessLog names the web access log the daemon watches; a variable for
// tests.
var doctorAccessLog = daemon.WatchedAccessLog

// doctorHAProxy reads the host's haproxy; a variable for tests.
var doctorHAProxy = func() haproxyView {
	v := haproxyView{host: checks.DetectHAProxy(), journal: maillog.JournalUsable()}
	if !v.host.Running || !v.journal {
		return v
	}
	for _, path := range v.host.Configs {
		if info, err := os.Stat(path); err == nil && info.ModTime().After(v.changed) {
			v.changed = info.ModTime()
		}
	}
	units, senders := checks.HAProxyJournal()
	rules := senders()
	lines, err := maillog.ReadJournalTail(units, nil, rules, haproxyDoctorEntries)
	v.err = err
	v.readEntries(lines, rules)
	// Not being able to tell is no reason to warn about dropped entries.
	if notes, err := maillog.ReadJournalTail(nil, []string{"systemd-journald"}, nil, haproxyDoctorEntries); err == nil {
		v.dropped = haproxyEntriesDropped(notes, time.Now())
	}
	return v
}

// readEntries applies the same sender checks as the live reader. The
// latest readable request tells us whether the current worker is known.
func (v *haproxyView) readEntries(lines []maillog.Line, rules []maillog.SenderRule) {
	for _, l := range lines {
		if maillog.TrustedLine(l, rules) {
			v.lines = append(v.lines, l)
		}
	}
	for i := len(v.lines) - 1; i >= 0; i-- {
		l := v.lines[i]
		if _, _, _, ok := checks.HAProxyRequest(l.Message); ok && !l.Position.ObservedAt.Before(v.changed) {
			v.host.Rewrite = v.host.RewriteFor(l)
			break
		}
	}
}

// haproxyEntriesDropped reports whether journald says it dropped haproxy
// entries in the last day. Only its own notes have the driver transport.
func haproxyEntriesDropped(notes []maillog.Line, now time.Time) bool {
	for _, n := range notes {
		age := now.Sub(n.Position.ObservedAt)
		if n.Transport != "driver" || age < 0 || age > 24*time.Hour || !strings.Contains(n.Message, "Suppressed ") {
			continue
		}
		if strings.HasSuffix(n.Message, " haproxy.service") || strings.HasSuffix(n.Message, "/haproxy.service") {
			return true
		}
	}
	return false
}

// haproxyDoctorChecks reports whether CSM sees the web requests haproxy
// handles and may block their senders. A host without haproxy gets no row.
func haproxyDoctorChecks(v haproxyView) []DoctorCheck {
	if !v.host.Running && !v.host.Outside {
		return nil
	}
	warn := func(message, fix string) []DoctorCheck {
		return []DoctorCheck{{Name: "haproxy log", Status: "warn", Message: message, Fix: fix}}
	}
	if v.host.Outside {
		return warn("haproxy runs outside haproxy.service, in a container or another unit: CSM does not read its log and sees no attack through it",
			"run the packaged haproxy service, or protect the web servers behind this host")
	}
	if !v.journal {
		return warn("syslog does not go through journald here, so CSM does not read haproxy's log and sees no attack through it",
			"use a build with journal support and run journald as the syslog socket (/dev/log) with journal storage enabled")
	}
	if v.err != nil {
		return warn("haproxy's journal entries could not be read: "+v.err.Error(), "run csm doctor as root")
	}
	var entries, requests, unread int
	for _, l := range v.lines {
		if l.Position.ObservedAt.Before(v.changed) {
			continue
		}
		entries++
		if _, _, _, ok := checks.HAProxyRequest(l.Message); ok {
			requests++
		} else if checks.HAProxyUnreadHTTP(l.Message) {
			unread++
		}
	}
	const httplog = "set option httplog, option httpslog or option httplog clf on every HTTP frontend, then reload haproxy"
	switch {
	case entries == 0:
		return warn("no haproxy entry in the journal since its configuration last changed: CSM sees no attack through it",
			"if haproxy has had traffic since, send its log to /dev/log and make that socket reachable inside its chroot; see haproxy log source in the detection documentation")
	case requests == 0:
		return warn("haproxy logs no HTTP request CSM can read, so it sees no attack through haproxy", httplog)
	case unread > 0:
		return warn("an HTTP frontend logs each connection without its request, so CSM sees no attack through it", httplog)
	case v.host.Rewrite != "":
		return warn("haproxy may replace the client address it logs ("+v.host.Rewrite+"): attacks seen through haproxy alert and are not blocked",
			"block attackers on the proxy in front of this host; if clients connect to haproxy directly, remove the setting and reload haproxy")
	case v.dropped:
		return warn("journald dropped haproxy entries in the last day because there were too many: CSM can miss attacks through haproxy",
			"set LogRateLimitIntervalSec=0 in a systemd override for haproxy.service and restart haproxy")
	}
	return []DoctorCheck{{Name: "haproxy log", Status: "ok", Message: "CSM reads haproxy's requests from the journal, with the address that connected"}}
}

// accessLogDoctorChecks reports whether the access log the daemon watches at
// path holds requests it can read. Empty path: it watches none.
func accessLogDoctorChecks(path string) []DoctorCheck {
	if path == "" {
		return nil
	}
	c := DoctorCheck{Name: "web access log", Status: "ok"}
	tail, err := fileTail(path, accessLogDoctorTail)
	if err != nil {
		c.Status, c.Message, c.Fix = "warn", "the web access log could not be read: "+err.Error(), "run csm doctor as root"
		return []DoctorCheck{c}
	}
	lines := 0
	for line := range strings.SplitSeq(tail, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines++
		if daemon.AccessLogLineReadable(line) {
			c.Message = "CSM reads requests from " + path
			return []DoctorCheck{c}
		}
	}
	if lines == 0 {
		c.Message = path + " is empty"
		return []DoctorCheck{c}
	}
	c.Status = "warn"
	c.Message = "CSM can read no request in " + path + ", so login attacks in it are not seen"
	c.Fix = "write it in the combined log format, or list a log that is in web_server.access_logs; CSM reads haproxy from the journal, not from a file"
	return []DoctorCheck{c}
}

// fileTail returns the last size bytes of the file at path.
func fileTail(path string, size int64) (string, error) {
	// #nosec G304 -- the access log web_server.access_logs or platform detection names.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	start := max(0, info.Size()-size-1)
	data, err := io.ReadAll(io.NewSectionReader(f, start, size+1))
	if err != nil {
		return "", err
	}
	text := string(data)
	if int64(len(data)) > size {
		// The extra byte tells us whether the window starts at a line
		// boundary. A single oversized line is not an empty log.
		if _, rest, found := strings.Cut(text, "\n"); found && rest != "" {
			return rest, nil
		}
		text = text[1:]
	}
	return text, nil
}
