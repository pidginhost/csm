//go:build linux && journal

package maillog

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestJournalBootIDUsesOnlyInitsView(t *testing.T) {
	proc := journalProcPath
	t.Cleanup(func() { journalProcPath = proc })
	journalProcPath = t.TempDir()
	path := filepath.Join(journalProcPath, "1/root/proc/sys/kernel/random/boot_id")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if boot, err := journalBootID(); !errors.Is(err, os.ErrNotExist) || boot != "" {
		t.Error("missing init view fell back to the reader's boot id")
	}
	for _, id := range []string{
		"", "0123",
		"01234567-89ab-cdef-0123-456789abcdeg",
		"01234567--89ab-cdef-0123456789abcdef",
		"00000000-0000-0000-0000-000000000000",
	} {
		if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if boot, err := journalBootID(); err == nil || boot != "" {
			t.Errorf("accepted invalid boot id %q", id)
		}
	}
	if err := os.WriteFile(path, []byte("01234567-89AB-4DEF-8123-456789ABCDEF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if boot, err := journalBootID(); err != nil || boot != "0123456789ab4def8123456789abcdef" {
		t.Errorf("did not use init's normalized boot id, error %v", err)
	}
}

// A successful attachment tells the supervisor it can stop retrying. Neither
// the service's boot id nor an all-boots search is safe without init's view.
func TestJournalReaderRefusesAnUnverifiedBoot(t *testing.T) {
	proc := journalProcPath
	t.Cleanup(func() { journalProcPath = proc })
	journalProcPath = t.TempDir()
	reader := NewJournalReader([]string{"csm-queue-regression.service"}, NewQueue())
	if lines, err := reader.Run(t.Context()); !errors.Is(err, os.ErrNotExist) || lines != nil {
		t.Fatalf("attached without a verified boot id, error %v", err)
	}
}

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

// A read error during catch-up must not switch to this boot while older
// entries are still unread.
func TestFollowJournalRetriesReadBeforeNarrowing(t *testing.T) {
	failure := errors.New("journal read failed")
	reads, filters := 0, 0
	journal := &followJournal{
		journalEntries: sourceQueueJournal{next: func() (uint64, error) {
			reads++
			if reads == 1 {
				return 0, failure
			}
			return 1, nil
		}},
		refilter: func() error { filters++; return nil },
	}
	if n, err := journal.Next(); n != 0 || !errors.Is(err, failure) {
		t.Fatalf("first read = %d, %v, want the read error", n, err)
	}
	if n, err := journal.Next(); n != 1 || err != nil || filters != 0 {
		t.Fatalf("retry = %d, %v after %d filter changes, want one entry with the original filter", n, err, filters)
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
	for _, units := range [][]string{nil, {"sshd@"}} {
		got = followMatches(units, nil, boot)
		want = [][]string{{"_BOOT_ID=" + boot}}
		if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
			t.Errorf("units %q: matches %q, want %q", units, got, want)
		}
	}
}
