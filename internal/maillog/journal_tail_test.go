//go:build linux && journal

package maillog

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/coreos/go-systemd/v22/sdjournal"
)

var errUnreadable = errors.New("entry unreadable")

// tailJournal is a journal of entries, oldest first, read back from its tail.
type tailJournal struct {
	entries []*sdjournal.JournalEntry
	pos     int
	// unreadable names entries GetEntry fails on; brokenAt is the entry
	// Previous cannot move to, -1 for none.
	unreadable map[int]bool
	brokenAt   int
}

func newTailJournal(n int) *tailJournal {
	j := &tailJournal{pos: n, unreadable: map[int]bool{}, brokenAt: -1}
	for i := range n {
		j.entries = append(j.entries, &sdjournal.JournalEntry{
			Fields:            map[string]string{"MESSAGE": fmt.Sprintf("entry %d", i)},
			Cursor:            fmt.Sprintf("s=1;i=%d", i),
			RealtimeTimestamp: uint64(1_790_000_000_000_000 + i),
		})
	}
	return j
}

func (j *tailJournal) Previous() (uint64, error) {
	if j.pos == 0 {
		return 0, nil
	}
	if j.pos-1 == j.brokenAt {
		return 0, errors.New("journal file corrupted")
	}
	j.pos--
	return 1, nil
}

func (j *tailJournal) GetEntry() (*sdjournal.JournalEntry, error) {
	if j.unreadable[j.pos] {
		return nil, errUnreadable
	}
	return j.entries[j.pos], nil
}

// tailLines are the lines of j's entries at idx, as the follow reader
// renders them.
func tailLines(j *tailJournal, idx ...int) []Line {
	var out []Line
	for _, i := range idx {
		out = append(out, JournalLine(j.entries[i].Fields, journalPosition(j.entries[i])))
	}
	return out
}

// sameLines reports whether a and b hold the same messages at the same
// positions.
func sameLines(a, b []Line) bool {
	return slices.EqualFunc(a, b, func(x, y Line) bool { return x.Message == y.Message && x.Position == y.Position })
}

// A tail read returns the newest entries, oldest first, each named by its
// cursor and the time journald recorded it.
func TestJournalTailReadsNewestEntriesOldestFirst(t *testing.T) {
	j := newTailJournal(5)
	lines, err := readJournalTail(j, 3)
	if err != nil {
		t.Fatal(err)
	}
	if want := tailLines(j, 2, 3, 4); !sameLines(lines, want) || want[2].Position.Stream != "journal" {
		t.Fatalf("lines %+v, want %+v", lines, want)
	}
}

// A journal shorter than the window is read whole.
func TestJournalTailReadsAShortJournalWhole(t *testing.T) {
	j := newTailJournal(2)
	lines, err := readJournalTail(j, 5)
	if err != nil {
		t.Fatal(err)
	}
	if want := tailLines(j, 0, 1); !sameLines(lines, want) {
		t.Fatalf("lines %+v, want %+v", lines, want)
	}
}

// An unreadable entry keeps its place in the window, so damaged entries
// cannot widen the read past it.
func TestJournalTailCountsUnreadableEntries(t *testing.T) {
	j := newTailJournal(5)
	j.unreadable[3] = true
	lines, err := readJournalTail(j, 3)
	if !errors.Is(err, errUnreadable) {
		t.Fatalf("tail error = %v, want the entry read error", err)
	}
	if want := tailLines(j, 2, 4); !sameLines(lines, want) {
		t.Fatalf("lines %+v, want %+v", lines, want)
	}
}

// A read that cannot move further back returns the entries it read with
// the error.
func TestJournalTailKeepsEntriesReadBeforeAnError(t *testing.T) {
	j := newTailJournal(5)
	j.brokenAt = 2
	lines, err := readJournalTail(j, 4)
	if err == nil {
		t.Fatal("no error from a broken journal")
	}
	if want := tailLines(j, 3, 4); !sameLines(lines, want) {
		t.Fatalf("lines %+v, want %+v", lines, want)
	}
}
