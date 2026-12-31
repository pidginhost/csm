//go:build linux && journal

package maillog

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	// after is the cursor of the last entry already read, set by StartAfter.
	after string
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

// StartAfter makes Run continue after the entry cursor names instead of
// starting at the journal's tail.
func (r *JournalReader) StartAfter(cursor string) { r.after = cursor }

func (r *JournalReader) Run(ctx context.Context) (<-chan Line, error) {
	out := r.queue.channel()

	j, err := openJournal(r.units, r.identifiers, nil)
	if err != nil {
		close(out)
		return nil, err
	}
	// Cancellation still needs the loop's accounting and close, but
	// there is no position to seek if it will never read.
	var follow journalEntries = j
	if ctx.Err() == nil {
		follow, err = r.place(j)
		if err != nil {
			_ = j.Close()
			close(out)
			return nil, err
		}
	}

	r.queue.file.replaced()
	go r.loop(ctx, follow, out)
	return out, nil
}

// place puts j where r starts and returns the journal to follow from there.
func (r *JournalReader) place(j *sdjournal.Journal) (*followJournal, error) {
	boot, err := journalBootID()
	if err != nil {
		return nil, fmt.Errorf("boot id: %w", err)
	}
	live := followMatches(r.units, r.identifiers, boot)
	follow := &followJournal{journalEntries: j, boot: boot}
	follow.refilter = func() error {
		j.FlushMatches()
		return addJournalMatches(j, live)
	}
	if r.after == JournalHead {
		follow.resume = j
		return follow, j.SeekHead()
	}
	if err = follow.refilter(); err != nil {
		return nil, err
	}
	if r.after == "" {
		_, err = seekJournalTail(j)
		return follow, err
	}

	// A cursor can identify this boot's entry by sequence alone. Ask
	// the journal first. A boot field also identifies a rotated entry.
	match, err := matchCursor(j, r.after)
	if match || err != nil && !errors.Is(err, sdjournal.ErrNoTestCursor) {
		return follow, err
	}
	follow.resume = j
	if strings.Contains(";"+r.after+";", ";b="+boot+";") {
		follow.liveCursor = r.after
		follow.ended = true
		return follow, nil
	}

	// An older cursor may itself be the tail saved at attachment.
	// Remember this boot's tail before catching up, never after waiting
	// for a new entry, which would skip that entry.
	follow.liveCursor, err = seekJournalTail(j)
	if err != nil {
		return nil, err
	}
	follow.atTail = true
	j.FlushMatches()
	if err = addJournalMatches(j, journalMatchGroups(r.units, r.identifiers, nil)); err != nil {
		return nil, err
	}
	placed, err := seekAfter(j, r.after)
	follow.ended = !placed && err == nil
	return follow, err
}

// journalBootID returns the boot id journald records, which is the one init
// sees. In a container, systemd 249 and 252 show the host's id to a service with
// ProtectKernelTunables, and a filter on that id would match nothing.
func journalBootID() (string, error) {
	// #nosec G304 -- fixed kernel path under the journal probe's proc root.
	id, err := os.ReadFile(filepath.Join(journalProcPath, "1/root/proc/sys/kernel/random/boot_id"))
	if err != nil {
		return "", err
	}
	boot := strings.TrimSpace(string(id))
	if len(boot) == 36 && boot[8] == '-' && boot[13] == '-' && boot[18] == '-' && boot[23] == '-' {
		boot = strings.ReplaceAll(boot, "-", "")
	}
	if _, err := hex.DecodeString(boot); err != nil || len(boot) != 32 || boot == strings.Repeat("0", 32) {
		return "", errors.New("invalid boot id from init")
	}
	return strings.ToLower(boot), nil
}

// seekJournalTail returns the last matching cursor and leaves j after it.
func seekJournalTail(j *sdjournal.Journal) (string, error) {
	if err := j.SeekTail(); err != nil {
		return "", fmt.Errorf("seek tail: %w", err)
	}
	previous, err := j.Previous()
	if err != nil {
		return "", fmt.Errorf("position tail: %w", err)
	}
	// An empty filtered journal has no tail cursor. Start at the head so the
	// first record from a selected service can advance the reader.
	if previous == 0 {
		if err := j.SeekHead(); err != nil {
			return "", fmt.Errorf("seek empty journal: %w", err)
		}
		return "", nil
	}
	return j.GetCursor()
}

type cursorJournal interface {
	SeekCursor(cursor string) error
	TestCursor(cursor string) error
	Next() (uint64, error)
	Previous() (uint64, error)
	SeekHead() error
}

// matchCursor distinguishes an exact match, the next surviving entry
// (ErrNoTestCursor), and the end of the journal (false, nil).
func matchCursor(j cursorJournal, cursor string) (bool, error) {
	if err := j.SeekCursor(cursor); err != nil {
		return false, fmt.Errorf("seek cursor: %w", err)
	}
	moved, err := j.Next()
	if err != nil {
		return false, fmt.Errorf("position cursor: %w", err)
	}
	if moved == 0 {
		return false, nil
	}
	err = j.TestCursor(cursor)
	if err == nil {
		return true, nil
	}
	return false, fmt.Errorf("test cursor: %w", err)
}

// seekAfter places j so that Next returns the first entry after cursor. It
// reports false when the journal has nothing at or after it.
func seekAfter(j cursorJournal, cursor string) (bool, error) {
	match, err := matchCursor(j, cursor)
	if !errors.Is(err, sdjournal.ErrNoTestCursor) {
		return match, err
	}
	// The entry is gone and j stands on the one after it, not read yet.
	moved, err := j.Previous()
	if err == nil && moved == 0 {
		err = j.SeekHead()
	}
	if err != nil {
		return false, fmt.Errorf("position cursor: %w", err)
	}
	return true, nil
}

type journalEntries interface {
	Next() (uint64, error)
	GetEntry() (*sdjournal.JournalEntry, error)
	Wait(time.Duration) int
	Close() error
}

// followJournal sets the filter again after each end of the journal. journald
// counts a new entry before it links the entry to its fields. A search in
// between finds nothing, and libsystemd then skips the file until the count
// changes again. Setting the filter drops that shortcut and keeps the place.
type followJournal struct {
	journalEntries
	refilter   func() error
	ended      bool
	boot       string
	resume     cursorJournal
	liveCursor string
	atTail     bool
}

func (j *followJournal) GetEntry() (*sdjournal.JournalEntry, error) {
	entry, err := j.journalEntries.GetEntry()
	if err == nil && j.resume != nil {
		// Once there is history to deliver, the saved cursor was not
		// the tail. Only this boot's entries actually read count.
		if j.atTail {
			j.liveCursor, j.atTail = "", false
		}
		if entry.Fields["_BOOT_ID"] == j.boot {
			j.liveCursor = entry.Cursor
		}
	}
	return entry, err
}

func (j *followJournal) Next() (uint64, error) {
	if j.ended {
		if err := j.refilter(); err != nil {
			return 0, err
		}
		// Another boot's last entry can fall on either side of this boot's
		// entries by wall clock. Switch at this boot's own cursor only once.
		if j.resume != nil {
			if j.liveCursor == "" {
				if err := j.resume.SeekHead(); err != nil {
					return 0, err
				}
			} else if placed, err := seekAfter(j.resume, j.liveCursor); err != nil || !placed {
				return 0, err
			}
			j.resume = nil
		}
	}
	n, err := j.journalEntries.Next()
	j.ended = err == nil && n == 0
	return n, err
}

// followMatches selects this boot's entries only. A new search orders entries
// of other boots by wall clock, so after a clock correction it would read old
// ones again.
func followMatches(units, identifiers []string, boot string) [][]string {
	groups := journalMatchGroups(units, identifiers, nil)
	if len(groups) == 0 {
		return [][]string{{"_BOOT_ID=" + boot}}
	}
	for i := range groups {
		groups[i] = append(groups[i], "_BOOT_ID="+boot)
	}
	return groups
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
		if !r.queue.sendJournal(ctx, out, journalEntryLine(entry)) {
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
	if err = addJournalMatches(j, journalMatchGroups(units, identifiers, rules)); err != nil {
		_ = j.Close()
		return nil, err
	}
	return j, nil
}

func addJournalMatches(j *sdjournal.Journal, groups [][]string) error {
	for i, group := range groups {
		for _, match := range group {
			if err := j.AddMatch(match); err != nil {
				return fmt.Errorf("AddMatch %s: %w", match, err)
			}
		}
		if i == len(groups)-1 {
			continue
		}
		if err := j.AddDisjunction(); err != nil {
			return fmt.Errorf("AddDisjunction: %w", err)
		}
	}
	return nil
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

// ReadJournalAfter returns the entries written after the one cursor names,
// oldest first. It walks back from the tail over at
// most maxEntries entries and maxBytes of messages, so the newest are kept;
// complete is false when that bound left older entries unread.
func ReadJournalAfter(units, identifiers []string, rules []SenderRule, cursor string, _ time.Time, maxEntries, maxBytes int) (lines []Line, complete bool, err error) {
	j, err := openJournal(units, identifiers, rules)
	if err != nil {
		return nil, false, err
	}
	// A read-only handle: closing it cannot lose an entry already read.
	defer func() { _ = j.Close() }()
	// Bound the walk by the first unread cursor in this selection. The
	// saved entry can be absent from the trusted sender filter, and wall
	// time can run backwards or be equal for consecutive entries.
	first := ""
	if cursor != JournalHead {
		placed, err := seekAfter(j, cursor)
		if err != nil || !placed {
			return nil, err == nil, err
		}
		moved, err := j.Next()
		if err != nil || moved == 0 {
			return nil, err == nil, err
		}
		first, err = j.GetCursor()
		if err != nil {
			return nil, false, err
		}
	}
	if err := j.SeekTail(); err != nil {
		return nil, false, fmt.Errorf("seek tail: %w", err)
	}
	return readJournalRange(j, maxEntries, maxBytes, first, func(e *sdjournal.JournalEntry) bool { return e.Cursor == cursor })
}

type tailEntries interface {
	Previous() (uint64, error)
	GetEntry() (*sdjournal.JournalEntry, error)
}

// readJournalTail steps back over at most n entries from the tail. An
// unreadable entry still takes its place in the window: damaged entries must
// not stretch one read over the whole journal.
func readJournalTail(j tailEntries, n int) ([]Line, error) {
	lines, _, err := readJournalBack(j, n, math.MaxInt, func(*sdjournal.JournalEntry) bool { return false })
	return lines, err
}

// readJournalBack is readJournalTail that also stops before the entry stop
// names and once the messages pass maxBytes. complete reports that it reached
// that entry or the start of the journal.
func readJournalBack(j tailEntries, n, maxBytes int, stop func(*sdjournal.JournalEntry) bool) (lines []Line, complete bool, readErr error) {
	return readJournalRange(j, n, maxBytes, "", stop)
}

func readJournalRange(j tailEntries, n, maxBytes int, first string, stop func(*sdjournal.JournalEntry) bool) (lines []Line, complete bool, readErr error) {
	for size := 0; n > 0 && size < maxBytes; n-- {
		moved, err := j.Previous()
		if err != nil {
			readErr = errors.Join(readErr, fmt.Errorf("journal previous: %w", err))
			break
		}
		if moved == 0 {
			complete = true
			break
		}
		entry, err := j.GetEntry()
		if err != nil {
			if readErr == nil {
				readErr = fmt.Errorf("journal entry: %w", err)
			}
			// The unreadable entry might be the first unread cursor.
			// Crossing it could count already handled entries again.
			if first != "" {
				break
			}
			continue
		}
		if stop(entry) {
			complete = true
			break
		}
		line := journalEntryLine(entry)
		if len(line.Message) > maxBytes-size {
			break
		}
		size += len(line.Message)
		lines = append(lines, line)
		if first != "" && entry.Cursor == first {
			complete = true
			break
		}
	}
	slices.Reverse(lines)
	return lines, complete, readErr
}

func journalEntryLine(entry *sdjournal.JournalEntry) Line {
	line := JournalLine(entry.Fields, journalPosition(entry))
	line.Resume.Cursor = entry.Cursor
	return line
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
