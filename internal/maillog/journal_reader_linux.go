//go:build linux && journal

package maillog

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/coreos/go-systemd/v22/sdjournal"
)

// JournalReader streams MESSAGE fields from systemd-journald for the
// given unit names. Only available on Linux builds with the `journal`
// tag; default builds get the stub from journal_reader_stub.go.
type JournalReader struct {
	units       []string
	identifiers []string
	queue       *Queue
}

// NewJournalReader constructs a JournalReader matching the given systemd
// unit names (e.g., "postfix", "postfix@-", "dovecot", or full "*.service"
// names). Journal matches are exact; a name is never a glob.
func NewJournalReader(units []string, queue *Queue) *JournalReader {
	return NewJournalReaderFor(units, nil, queue)
}

// NewJournalReaderFor also selects entries by program identifier, for a
// service whose instance units no exact unit name covers.
func NewJournalReaderFor(units, identifiers []string, queue *Queue) *JournalReader {
	return &JournalReader{units: units, identifiers: identifiers, queue: queue}
}

func JournalSupported() bool { return true }

func (r *JournalReader) Run(ctx context.Context) (<-chan Line, error) {
	out := r.queue.channel()

	j, err := openJournal(r.units, r.identifiers, nil)
	if err != nil {
		close(out)
		return nil, err
	}
	if err = j.SeekTail(); err != nil {
		_ = j.Close()
		close(out)
		return nil, fmt.Errorf("seek tail: %w", err)
	}
	previous, err := j.Previous()
	if err != nil {
		_ = j.Close()
		close(out)
		return nil, fmt.Errorf("position tail: %w", err)
	}
	// An empty filtered journal has no tail cursor. Start at the head so the
	// first record from a selected service can advance the reader.
	if previous == 0 {
		if err := j.SeekHead(); err != nil {
			_ = j.Close()
			close(out)
			return nil, fmt.Errorf("seek empty journal: %w", err)
		}
	}

	r.queue.file.replaced()
	go r.loop(ctx, j, out)
	return out, nil
}

type journalEntries interface {
	Next() (uint64, error)
	GetEntry() (*sdjournal.JournalEntry, error)
	Wait(time.Duration) int
	Close() error
}

func (r *JournalReader) loop(ctx context.Context, j journalEntries, out chan<- Line) {
	defer close(out)
	r.queue.journal.begin()
	normal, closed := false, false
	defer func() { r.queue.finishJournal(normal, closed) }()
	defer func() {
		if !normal {
			r.queue.journal.outcome(true, true)
		}
		r.queue.journal.progress()
		if err := j.Close(); err != nil {
			r.queue.journal.outcome(true, true)
		}
		closed = true
	}()

	for {
		select {
		case <-ctx.Done():
			normal = true
			return
		default:
		}

		r.queue.journal.progress()
		n, err := j.Next()
		if err != nil {
			r.queue.journal.outcome(true, true)
			fmt.Println("journal Next:", err)
			time.Sleep(time.Second)
			continue
		}
		if n == 0 {
			// No new entry; wait up to 2s for one.
			r.queue.journal.outcome(false, false)
			r.queue.journal.progress()
			if j.Wait(2*time.Second) < 0 {
				r.queue.journal.outcome(true, true)
			}
			continue
		}
		r.queue.journal.selectEntry()
		entry, err := j.GetEntry()
		if err != nil {
			r.queue.lose()
			r.queue.journal.outcome(true, false)
			r.queue.journal.releaseEntry()
			continue
		}
		r.queue.journal.outcome(false, false)
		if !r.queue.sendJournal(ctx, out, JournalLine(entry.Fields, journalPosition(entry))) {
			normal = true
			return
		}
	}
}

// openJournal opens the journal selecting the units' and identifiers'
// entries, from the uids rules trust when there are rules.
func openJournal(units, identifiers []string, rules []SenderRule) (*sdjournal.Journal, error) {
	j, err := sdjournal.NewJournal()
	if err != nil {
		return nil, fmt.Errorf("opening journal: %w", err)
	}
	groups := journalMatchGroups(units, identifiers, rules)
	for i, group := range groups {
		for _, match := range group {
			if err = j.AddMatch(match); err != nil {
				_ = j.Close()
				return nil, fmt.Errorf("AddMatch %s: %w", match, err)
			}
		}
		if i == len(groups)-1 {
			continue
		}
		if err = j.AddDisjunction(); err != nil {
			_ = j.Close()
			return nil, fmt.Errorf("AddDisjunction: %w", err)
		}
	}
	return j, nil
}

// ReadJournalTail returns the newest n entries of the units and identifiers
// selected by the sender filters, oldest first, rendered as the follow reader
// renders them. The caller still checks each with TrustedLine. A partial read
// returns the readable entries in the window alongside the error.
func ReadJournalTail(units, identifiers []string, rules []SenderRule, n int) ([]Line, error) {
	j, err := openJournal(units, identifiers, rules)
	if err != nil {
		return nil, err
	}
	// A read-only handle: closing it cannot lose an entry already read.
	defer func() { _ = j.Close() }()
	if err := j.SeekTail(); err != nil {
		return nil, fmt.Errorf("seek tail: %w", err)
	}
	return readJournalTail(j, n)
}

type tailEntries interface {
	Previous() (uint64, error)
	GetEntry() (*sdjournal.JournalEntry, error)
}

// readJournalTail steps back over at most n entries from the tail. An
// unreadable entry still takes its place in the window: damaged entries must
// not stretch one read over the whole journal.
func readJournalTail(j tailEntries, n int) ([]Line, error) {
	var lines []Line
	var readErr error
	for range n {
		moved, err := j.Previous()
		if err != nil {
			readErr = errors.Join(readErr, fmt.Errorf("journal previous: %w", err))
			break
		}
		if moved == 0 {
			break
		}
		entry, err := j.GetEntry()
		if err != nil {
			if readErr == nil {
				readErr = fmt.Errorf("journal entry: %w", err)
			}
			continue
		}
		lines = append(lines, JournalLine(entry.Fields, journalPosition(entry)))
	}
	slices.Reverse(lines)
	return lines, readErr
}

// journalPosition names the entry by its cursor and the time journald
// recorded it.
func journalPosition(entry *sdjournal.JournalEntry) Position {
	cursor := journalCursor(entry.Cursor)
	if cursor == "" || entry.RealtimeTimestamp > math.MaxInt64 {
		return Position{}
	}
	at := time.UnixMicro(int64(entry.RealtimeTimestamp))
	// Parked observations use time.Time's RFC3339 JSON encoding.
	if at.Year() > 9999 {
		return Position{}
	}
	return Position{Stream: "journal", Cursor: cursor, ObservedAt: at}
}
