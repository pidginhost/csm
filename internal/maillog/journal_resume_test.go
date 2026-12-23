//go:build linux && journal

package maillog

import (
	"errors"
	"slices"
	"testing"

	"github.com/coreos/go-systemd/v22/sdjournal"
)

func entryCursors(lines []Line) []string {
	var out []string
	for _, l := range lines {
		out = append(out, l.Resume.Cursor)
	}
	return out
}

func TestJournalBacklogReadsBackToTheSavedEntry(t *testing.T) {
	at := func(i int) func(*sdjournal.JournalEntry) bool {
		return func(e *sdjournal.JournalEntry) bool { return e.Cursor == newTailJournal(9).entries[i].Cursor }
	}
	size := len(journalEntryLine(newTailJournal(5).entries[4]).Message)
	never := func(*sdjournal.JournalEntry) bool { return false }
	for _, tc := range []struct {
		name        string
		n, maxBytes int
		stop        func(*sdjournal.JournalEntry) bool
		want        []string
		complete    bool
	}{
		{"to the saved entry", 9, 1 << 20, at(2), []string{"s=1;i=3", "s=1;i=4"}, true},
		{"nothing new", 9, 1 << 20, at(4), nil, true},
		{"to the start of the journal", 9, 1 << 20, never, []string{"s=1;i=0", "s=1;i=1", "s=1;i=2", "s=1;i=3", "s=1;i=4"}, true},
		{"newest by count", 2, 1 << 20, at(0), []string{"s=1;i=3", "s=1;i=4"}, false},
		{"newest by size", 9, size + 1, at(0), []string{"s=1;i=4"}, false},
		{"exact fit", 9, 2 * size, at(0), []string{"s=1;i=3", "s=1;i=4"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines, complete, err := readJournalBack(newTailJournal(5), tc.n, tc.maxBytes, tc.stop)
			if err != nil {
				t.Fatal(err)
			}
			if got := entryCursors(lines); !slices.Equal(got, tc.want) || complete != tc.complete {
				t.Fatalf("read %q, complete %v, want %q, %v", got, complete, tc.want, tc.complete)
			}
		})
	}
}

// cursorFake is a journal whose entries are numbered; gone ones were rotated
// away. pos is the entry last returned, -1 at the head.
type cursorFake struct {
	present []string
	pos     int
}

func (j *cursorFake) SeekCursor(c string) error {
	j.pos = -1
	for i, p := range j.present {
		if p >= c {
			j.pos = i - 1
			return nil
		}
	}
	j.pos = len(j.present) - 1
	return nil
}

func (j *cursorFake) TestCursor(c string) error {
	if j.present[j.pos] != c {
		return sdjournal.ErrNoTestCursor
	}
	return nil
}

func (j *cursorFake) Next() (uint64, error) {
	if j.pos+1 >= len(j.present) {
		return 0, nil
	}
	j.pos++
	return 1, nil
}

func (j *cursorFake) Previous() (uint64, error) {
	if j.pos <= 0 {
		return 0, nil
	}
	j.pos--
	return 1, nil
}

func (j *cursorFake) SeekHead() error { j.pos = -1; return nil }

func TestJournalContinuesAfterTheSavedEntry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present []string
		placed  bool
		next    string
	}{
		{"entry present", []string{"1", "2", "3"}, true, "3"},
		{"entry is the newest", []string{"1", "2"}, true, ""},
		{"entry gone", []string{"1", "3", "4"}, true, "3"},
		{"entry and all before it gone", []string{"3", "4"}, true, "3"},
		{"nothing left at or after it", []string{"1"}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := &cursorFake{present: tc.present}
			placed, err := seekAfter(j, "2")
			if err != nil || placed != tc.placed {
				t.Fatalf("placed %v, %v", placed, err)
			}
			if !placed {
				return
			}
			next := ""
			if n, _ := j.Next(); n == 1 {
				next = j.present[j.pos]
			}
			if next != tc.next {
				t.Fatalf("continues at %q, want %q", next, tc.next)
			}
		})
	}
}

type cursorFault struct{ cursorFake }

func (j *cursorFault) TestCursor(string) error { return errUnreadable }

func TestJournalCursorTestErrorStopsResume(t *testing.T) {
	j := &cursorFault{cursorFake{present: []string{"1", "2"}}}
	if ok, err := seekAfter(j, "1"); ok || !errors.Is(err, errUnreadable) {
		t.Fatalf("positioned %v, err %v", ok, err)
	}
}

func TestJournalBacklogByteBound(t *testing.T) {
	j := newTailJournal(3)
	lines, complete, err := readJournalBack(j, 3, 1, func(*sdjournal.JournalEntry) bool { return false })
	if err != nil || complete || len(lines) != 0 {
		t.Fatalf("oversize tail delivered %d entries, complete %v, error %v", len(lines), complete, err)
	}
}

func TestJournalUnreadableBoundary(t *testing.T) {
	j := newTailJournal(5)
	j.unreadable[2] = true
	lines, complete, err := readJournalRange(j, 5, 1<<20, j.entries[2].Cursor, func(*sdjournal.JournalEntry) bool { return false })
	if !errors.Is(err, errUnreadable) || complete || !slices.Equal(entryCursors(lines), []string{"s=1;i=3", "s=1;i=4"}) {
		t.Errorf("crossed unreadable cursor: %v, complete %v, err %v", entryCursors(lines), complete, err)
	}
}
