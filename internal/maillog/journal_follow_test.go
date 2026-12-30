//go:build linux && journal

package maillog

import (
	"errors"
	"slices"
	"testing"
)

// The filter is set again once per end of the journal and never in between,
// where it would repeat the search of every file for each entry.
func TestFollowJournalSetsFilterAfterEnd(t *testing.T) {
	var calls []string
	results := []uint64{1, 0, 0, 1, 1, 0}
	journal := &followJournal{
		journalEntries: sourceQueueJournal{next: func() (uint64, error) {
			calls = append(calls, "next")
			n := results[0]
			results = results[1:]
			return n, nil
		}},
		refilter: func() error { calls = append(calls, "filter"); return nil },
	}
	for _, want := range slices.Clone(results) {
		if n, err := journal.Next(); n != want || err != nil {
			t.Fatalf("Next = %d, %v, want %d", n, err, want)
		}
	}
	want := []string{"next", "next", "filter", "next", "filter", "next", "next", "next"}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls %q, want %q", calls, want)
	}
}

// A search with a partial filter would read other programs' entries.
func TestFollowJournalKeepsRetryingFilter(t *testing.T) {
	failure := errors.New("synthetic filter failure")
	results := []error{failure, failure, nil}
	searches := 0
	journal := &followJournal{
		journalEntries: sourceQueueJournal{next: func() (uint64, error) { searches++; return 0, nil }},
		refilter: func() error {
			err := results[0]
			results = results[1:]
			return err
		},
	}
	if _, err := journal.Next(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if n, err := journal.Next(); n != 0 || !errors.Is(err, failure) || searches != 1 {
			t.Fatalf("Next = %d, %v after %d searches, want the filter failure and no new search", n, err, searches)
		}
	}
	if _, err := journal.Next(); err != nil || searches != 2 || len(results) != 0 {
		t.Fatalf("error %v, %d searches, %d filters left", err, searches, len(results))
	}
}

func TestFollowMatchesRequireThisBoot(t *testing.T) {
	const boot = "0123456789abcdef0123456789abcdef"
	got := followMatches([]string{"postfix", "dovecot.service"}, []string{"exim"}, boot)
	want := [][]string{
		{"_SYSTEMD_UNIT=postfix.service", "_BOOT_ID=" + boot},
		{"_SYSTEMD_UNIT=dovecot.service", "_BOOT_ID=" + boot},
		{"SYSLOG_IDENTIFIER=exim", "_BOOT_ID=" + boot},
	}
	if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Fatalf("matches %q, want %q", got, want)
	}
}
