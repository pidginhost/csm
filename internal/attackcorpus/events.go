package attackcorpus

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/eximlog"
	"github.com/pidginhost/csm/internal/safepath"
)

// Source is where a host writes an event sample's input.
type Source string

const (
	SecureLog        Source = "secure"             // sshd, in /var/log/secure
	MessagesLog      Source = "messages"           // pure-ftpd, in /var/log/messages
	CpanelSessionLog Source = "cpanel_session_log" // cpsrvd logins and logouts
	CpanelAccessLog  Source = "cpanel_access_log"  // cpsrvd requests
	EximMainlog      Source = "exim_mainlog"
	MailLog          Source = "maillog" // Dovecot and Postfix, in the mail log file
	EximSpool        Source = "exim_spool"
)

// Sources lists every source an event can come from.
var Sources = []Source{SecureLog, MessagesLog, CpanelSessionLog, CpanelAccessLog, EximMainlog, MailLog, EximSpool}

// Event is one input of an event sample: the lines of one log, or one
// message in the Exim spool.
type Event struct {
	Source Source `json:"source"`
	// B64 names a base64 file beside the manifest holding log lines exactly
	// as the log writes them, one event per line.
	B64 string `json:"b64,omitempty"`
	// Year dates lines whose format has none, such as syslog's.
	Year int `json:"year,omitempty"`
	// At is when a spool message arrives, in RFC 3339.
	At string `json:"at,omitempty"`
	// MessageID is the spool message's Exim id. Header and Data name base64
	// files beside the manifest holding its -H and -D files; Data is optional.
	MessageID string `json:"message_id,omitempty"`
	Header    string `json:"header,omitempty"`
	Data      string `json:"data,omitempty"`
}

// Step is one input of an event sample, in replay order.
type Step struct {
	Source Source
	At     time.Time
	// Line is a log line without its line ending.
	Line string
	// MessageID, Header and Data are a spool message's.
	MessageID    string
	Header, Data []byte
}

var eximMessageID = regexp.MustCompile(`^[0-9A-Za-z]{6}-(?:[0-9A-Za-z]{6}-[0-9A-Za-z]{2}|[0-9A-Za-z]{11}-[0-9A-Za-z]{4})$`)

// Steps decodes a loaded event sample into one replay: every stream at its
// own lines' times, merged by time, with the stream listed first in the
// manifest first at one instant.
func (s Sample) Steps() ([]Step, error) {
	if s.corpusDir == "" {
		return nil, errors.New("sample has not been loaded")
	}
	root, err := safepath.OpenDir(s.corpusDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Walk(s.relativeDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return steps(dir, s.Events)
}

func steps(dir *safepath.Dir, events []Event) ([]Step, error) {
	var out []Step
	ids := map[string]bool{}
	for i, e := range events {
		got, err := eventSteps(dir, e)
		if err != nil {
			return nil, fmt.Errorf("event %d: %w", i+1, err)
		}
		if e.Source == EximSpool {
			if ids[e.MessageID] {
				return nil, fmt.Errorf("event %d: duplicate message id", i+1)
			}
			ids[e.MessageID] = true
		}
		out = append(out, got...)
	}
	slices.SortStableFunc(out, func(a, b Step) int { return a.At.Compare(b.At) })
	return out, nil
}

func eventSteps(dir *safepath.Dir, e Event) ([]Step, error) {
	if !slices.Contains(Sources, e.Source) {
		return nil, errors.New("unknown source")
	}
	if e.Source == EximSpool {
		return spoolStep(dir, e)
	}
	switch {
	case e.At != "" || e.MessageID != "" || e.Header != "" || e.Data != "":
		return nil, errors.New("a log event has no spool fields")
	case e.B64 == "":
		return nil, errors.New("a log event needs b64")
	case syslogSource(e.Source) && e.Year != 0 && (e.Year < 1971 || e.Year > 9999):
		return nil, errors.New("lines without a year need a year from 1971 to 9999")
	case !syslogSource(e.Source) && e.Year != 0:
		return nil, errors.New("year is only for lines without one")
	}
	data, err := eventFile(dir, e.B64)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	out := make([]Step, 0, len(lines))
	usedYear := false
	for n, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if syslogSource(e.Source) && len(line) >= len(time.Stamp) && !startsWithDigit(line) {
			if e.Year == 0 {
				return nil, fmt.Errorf("line %d: lines without a year need a year from 1971 to 9999", n+1)
			}
			usedYear = true
		}
		at, ok := lineTime(e.Source, line, e.Year, time.Local)
		if !ok || at.IsZero() {
			// A line can quote sample content.
			return nil, fmt.Errorf("line %d: no %s timestamp", n+1, e.Source)
		}
		if len(out) > 0 && at.Before(out[len(out)-1].At) {
			return nil, fmt.Errorf("line %d goes back in time", n+1)
		}
		out = append(out, Step{Source: e.Source, At: at, Line: line})
	}
	if e.Year != 0 && !usedYear {
		return nil, errors.New("year is only for lines without one")
	}
	return out, nil
}

func spoolStep(dir *safepath.Dir, e Event) ([]Step, error) {
	switch {
	case e.B64 != "" || e.Year != 0:
		return nil, errors.New("a spool event has no b64 or year")
	case !eximMessageID.MatchString(e.MessageID):
		return nil, errors.New("a spool event needs an Exim message id")
	case e.Header == "":
		return nil, errors.New("a spool event needs a header file")
	}
	at, ok := rfc3339(e.At)
	if !ok || at.IsZero() {
		return nil, errors.New("a spool event needs at, in RFC 3339")
	}
	readPart := func(file, suffix string) ([]byte, error) {
		data, err := eventFile(dir, file)
		if err != nil {
			return nil, fmt.Errorf("spool %s: %w", suffix, err)
		}
		if !bytes.HasPrefix(data, []byte(e.MessageID+suffix+"\n")) {
			return nil, fmt.Errorf("spool %s does not match message id", suffix)
		}
		return data, nil
	}
	header, err := readPart(e.Header, "-H")
	if err != nil {
		return nil, err
	}
	step := Step{Source: EximSpool, At: at, MessageID: e.MessageID, Header: header}
	if e.Data != "" {
		if step.Data, err = readPart(e.Data, "-D"); err != nil {
			return nil, err
		}
	}
	return []Step{step}, nil
}

func eventFile(dir *safepath.Dir, name string) ([]byte, error) {
	if filepath.Base(name) != name || !filepath.IsLocal(name) || !strings.HasSuffix(name, ".b64") {
		return nil, errors.New("event input must be a .b64 file beside the manifest")
	}
	data, err := content(dir, File{B64: name})
	if err != nil {
		return nil, errors.New("cannot read or decode event input")
	}
	return data, nil
}

// These sources can carry either a BSD syslog stamp or an RFC 3339 timestamp.
func syslogSource(src Source) bool {
	return src == SecureLog || src == MessagesLog || src == MailLog
}

// Go's time parser normalizes some invalid zone offsets. Check the wire
// format before asking it to validate the date and clock.
var rfc3339Shape = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$`)

func rfc3339(stamp string) (time.Time, bool) {
	if !rfc3339Shape.MatchString(stamp) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, stamp)
	return t, err == nil
}

// zoneAbsent marks civil time until it has been checked against the local
// zone. An explicit offset parsed by Exim never gets this location.
var zoneAbsent = time.FixedZone("unspecified", 0)

// localInstant rejects both missing and repeated wall times at a zone change.
func localInstant(wall time.Time, loc *time.Location) (time.Time, bool) {
	t := time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), wall.Nanosecond(), loc)
	_, offset := t.Zone()
	if !wall.Equal(t.Add(time.Duration(offset) * time.Second)) {
		return time.Time{}, false
	}
	start, end := t.ZoneBounds()
	for _, neighbor := range []time.Time{start.Add(-time.Nanosecond), end} {
		_, other := neighbor.In(loc).Zone()
		if other != offset {
			_, candidate := wall.Add(-time.Duration(other) * time.Second).In(loc).Zone()
			if candidate == other {
				return time.Time{}, false
			}
		}
	}
	return t, true
}

var numericZone = regexp.MustCompile(` [+-](?:[01][0-9]|2[0-3])[0-5][0-9]$`)
var accessRequestStart = regexp.MustCompile(`\][ \t]+"`)

// accessStamp locates the timestamp between the user and request. Either
// field can contain brackets, so two candidate boundaries cannot date a line.
func accessStamp(line string) (string, bool) {
	peer, rest, ok := strings.Cut(line, " ")
	if _, err := netip.ParseAddr(peer); !ok || err != nil {
		return "", false
	}
	ident, rest, ok := strings.Cut(rest, " ")
	if !ok || (ident != "-" && ident != "proxy") {
		return "", false
	}
	starts := accessRequestStart.FindAllStringIndex(rest, 2)
	if len(starts) != 1 {
		return "", false
	}
	head := rest[:starts[0][0]]
	open := strings.LastIndexByte(head, '[')
	if open < 2 || (head[open-1] != ' ' && head[open-1] != '\t') || strings.ContainsRune(head[:open], '"') {
		return "", false
	}
	return head[open+1:], true
}

func startsWithDigit(s string) bool {
	return len(s) > 0 && s[0] >= '0' && s[0] <= '9'
}

// lineTime reads the source's timestamp and never searches log messages for a date.
func lineTime(src Source, line string, year int, loc *time.Location) (time.Time, bool) {
	switch src {
	case SecureLog, MessagesLog, MailLog:
		if startsWithDigit(line) {
			end := strings.IndexAny(line, " \t")
			if end < 0 {
				end = len(line)
			}
			return rfc3339(line[:end])
		}
		const size = len(time.Stamp)
		if year < 1971 || year > 9999 || len(line) < size || (len(line) > size && line[size] != ' ' && line[size] != '\t') {
			return time.Time{}, false
		}
		wall, err := time.Parse("2006 "+time.Stamp, strconv.Itoa(year)+" "+line[:size])
		if err == nil {
			return localInstant(wall, loc)
		}
	case CpanelSessionLog:
		head, tail, ok := strings.Cut(line, "]")
		if !ok || !strings.HasPrefix(head, "[") || (tail != "" && tail[0] != ' ' && tail[0] != '\t') {
			return time.Time{}, false
		}
		stamp := strings.TrimSpace(head[1:])
		if numericZone.MatchString(stamp) {
			t, err := time.Parse(time.DateTime+" -0700", stamp)
			return t, err == nil
		}
		wall, err := time.Parse(time.DateTime, stamp)
		if err == nil {
			return localInstant(wall, loc)
		}
	case CpanelAccessLog:
		const layout = "01/02/2006:15:04:05 -0700"
		stamp, ok := accessStamp(line)
		if !ok || len(stamp) != len(layout) || !numericZone.MatchString(stamp) {
			return time.Time{}, false
		}
		t, err := time.Parse(layout, stamp)
		return t, err == nil
	case EximMainlog:
		t, ok := eximlog.LineTime(line, zoneAbsent)
		if ok && t.Location() == zoneAbsent {
			return localInstant(t, loc)
		}
		return t, ok
	}
	return time.Time{}, false
}
