package attackcorpus

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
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

var eximMessageID = regexp.MustCompile(`^[0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4}$`)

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
			return nil, fmt.Errorf("event %d (%s): %w", i+1, e.Source, err)
		}
		if e.Source == EximSpool {
			if ids[e.MessageID] {
				return nil, fmt.Errorf("event %d: duplicate message id %s", i+1, e.MessageID)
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
		return nil, fmt.Errorf("unknown source %q", e.Source)
	}
	if e.Source == EximSpool {
		return spoolStep(dir, e)
	}
	switch {
	case e.At != "" || e.MessageID != "" || e.Header != "" || e.Data != "":
		return nil, errors.New("a log event has no spool fields")
	case e.B64 == "":
		return nil, errors.New("a log event needs b64")
	case undated(e.Source) && (e.Year < 1971 || e.Year > 9999):
		return nil, errors.New("lines without a year need a year from 1971 to 9999")
	case !undated(e.Source) && e.Year != 0:
		return nil, errors.New("year is only for lines without one")
	}
	data, err := eventFile(dir, e.B64)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	out := make([]Step, 0, len(lines))
	for n, line := range lines {
		at, ok := lineTime(e.Source, line, e.Year)
		if !ok {
			// Fixed text: a line can quote sample content.
			return nil, fmt.Errorf("line %d: no %s timestamp", n+1, e.Source)
		}
		if len(out) > 0 && at.Before(out[len(out)-1].At) {
			return nil, fmt.Errorf("line %d goes back in time", n+1)
		}
		out = append(out, Step{Source: e.Source, At: at, Line: line})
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
	at, err := time.Parse(time.RFC3339, e.At)
	if err != nil {
		return nil, errors.New("a spool event needs at, in RFC 3339")
	}
	step := Step{Source: EximSpool, At: at, MessageID: e.MessageID}
	if step.Header, err = eventFile(dir, e.Header); err != nil {
		return nil, err
	}
	if e.Data != "" {
		if step.Data, err = eventFile(dir, e.Data); err != nil {
			return nil, err
		}
	}
	return []Step{step}, nil
}

func eventFile(dir *safepath.Dir, name string) ([]byte, error) {
	if filepath.Base(name) != name || !filepath.IsLocal(name) || !strings.HasSuffix(name, ".b64") {
		return nil, fmt.Errorf("%q must be a .b64 file beside the manifest", name)
	}
	return content(dir, File{B64: name})
}

// undated reports a source whose lines carry no year.
func undated(src Source) bool {
	return src == SecureLog || src == MessagesLog || src == MailLog
}

// lineTime reads a line's leading timestamp the way the source writes it,
// in local time where the line has no zone, as the readers take it.
func lineTime(src Source, line string, year int) (time.Time, bool) {
	switch src {
	case SecureLog, MessagesLog, MailLog:
		if len(line) < len(time.Stamp) {
			return time.Time{}, false
		}
		t, err := time.ParseInLocation(time.Stamp, line[:len(time.Stamp)], time.Local)
		if err != nil {
			return time.Time{}, false
		}
		return time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.Local), true
	case CpanelSessionLog:
		stamp, ok := bracketed(line, 0)
		if !ok {
			return time.Time{}, false
		}
		for _, layout := range []string{"2006-01-02 15:04:05 -0700", time.DateTime} {
			if t, err := time.ParseInLocation(layout, stamp, time.Local); err == nil {
				return t, true
			}
		}
	case CpanelAccessLog:
		// host - user [01/02/2006:15:04:05 -0700] "request" ...
		stamp, ok := bracketed(line, len("01/02/2006:15:04:05 -0700"))
		if !ok {
			return time.Time{}, false
		}
		t, err := time.Parse("01/02/2006:15:04:05 -0700", stamp)
		return t, err == nil
	case EximMainlog:
		p, _, ok := eximlog.SplitPrefix(line, time.Local)
		return p.Time, ok
	}
	return time.Time{}, false
}

// bracketed returns the text of the line's first [...], which must be size
// bytes long when size is set.
func bracketed(line string, size int) (string, bool) {
	open := strings.IndexByte(line, '[')
	if open < 0 {
		return "", false
	}
	end := strings.IndexByte(line[open:], ']')
	if end < 0 {
		return "", false
	}
	stamp := line[open+1 : open+end]
	return stamp, size == 0 || len(stamp) == size
}
