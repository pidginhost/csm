// Package maillog reads postfix/dovecot log lines from either a tailed file
// or systemd-journald, normalizing them into a single Line type so the
// daemon's mail-brute and PHP-relay parsers don't have to care which
// source supplied the line.
package maillog

import (
	"context"

	"github.com/pidginhost/csm/internal/queuehealth"
)

// Line is one mail-log entry, normalized across file and journal sources.
type Line struct {
	Source string // "file" | "journal"
	Unit   string // e.g., "postfix", "dovecot" (empty when from a file)
	// PID and UID come from journald, never the sender's SYSLOG_PID.
	// Transport is how the entry reached journald.
	PID       string
	UID       string
	Transport string
	// Exe is the sending process's executable as journald recorded it.
	Exe     string
	Message string // log line (for file: full line; for journal: see JournalLine)
	// Position is where the line was read; empty Stream when unknown.
	Position Position
	// Resume is where reading continues after this line; zero when unknown.
	Resume Resume
	ticket queuehealth.Ticket
}

// JournalHead marks a journal that had no matching entry at attachment.
// It is local state, never passed to systemd as a cursor.
const JournalHead = "head"

// Resume names the place after a line: an offset in the file with that inode,
// or the line's own journald cursor.
type Resume struct {
	Dev, Ino uint64
	Head     string
	Offset   int64
	Cursor   string
}

// Reader streams mail-log lines until the context is cancelled. Implementations
// must close the returned channel when ctx is done so consumers can drain
// cleanly. Consumers must call Line.Process, or use Supervise to account for
// every delivered and abandoned line.
type Reader interface {
	Run(ctx context.Context) (<-chan Line, error)
}
