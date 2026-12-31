//go:build linux && journal && kernelintegration

package maillog

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-systemd/v22/sdjournal"
)

// Offsets are from systemd's documented journal file format.
const (
	headerCompact  = 1 << 4
	headerSequence = 72
	headerEntries  = 152
)

// loggedJournal logs both messages as ident. It returns a copy of the journal
// file they went to, and where that file counts the entries of ident.
func loggedJournal(t *testing.T, ident, first, second string) (content []byte, linked int) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		if output, err := exec.CommandContext(t.Context(), args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", args[0], err, output)
		}
	}
	for _, message := range []string{first, second} {
		run("logger", "--socket-errors=on", "-t", ident, message)
	}
	run("journalctl", "--sync")
	field := []byte("SYSLOG_IDENTIFIER=" + ident)
	for _, dir := range journalDirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*", "*.journal"))
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			at := bytes.Index(data, field)
			if at < 0 {
				continue
			}
			content, linked = data, at-8
			if binary.LittleEndian.Uint32(data[12:])&headerCompact != 0 {
				linked -= 8
			}
		}
	}
	if content == nil || binary.LittleEndian.Uint64(content[linked:]) != 2 {
		t.Fatal("no journal file links both entries to their program")
	}
	return content, linked
}

// steppedJournal runs one step per wait and ends the reader after the last.
type steppedJournal struct {
	*sdjournal.Journal
	steps  []func()
	cancel context.CancelFunc
}

func (j *steppedJournal) Wait(time.Duration) int {
	if len(j.steps) == 0 {
		j.cancel()
		return sdjournal.SD_JOURNAL_NOP
	}
	j.steps[0]()
	j.steps = j.steps[1:]
	return sdjournal.SD_JOURNAL_APPEND
}

// A step can run on the reader goroutine, where t.Fatal cannot be used.
func putJournalCount(t *testing.T, path string, offset int, value uint64) func() {
	return func() {
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = file.Close() }()
		if _, err := file.WriteAt(binary.LittleEndian.AppendUint64(nil, value), int64(offset)); err != nil {
			t.Error(err)
		}
	}
}

// A search that meets a half-written entry finds it once it is complete,
// without waiting for another program to log something. The file counts the
// entry first and links it to its fields second.
func TestKernelJournalUnfinishedAppend(t *testing.T) {
	ident := fmt.Sprint("csm-unfinished-", time.Now().UnixNano())
	content, linked := loggedJournal(t, ident, "old", "new")
	path := filepath.Join(t.TempDir(), "system.journal")
	entries := binary.LittleEndian.Uint64(content[headerEntries:])
	binary.LittleEndian.PutUint64(content[linked:], 1)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	j, err := sdjournal.NewJournalFromFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	// Not before the open, which checks the count against the entry list.
	putJournalCount(t, path, headerEntries, entries-1)()
	queue := NewQueue()
	reader := NewJournalReaderFor(nil, []string{ident}, queue)
	follow, err := reader.place(j)
	if err != nil {
		_ = j.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	follow.journalEntries = &steppedJournal{
		Journal: j,
		steps:   []func(){putJournalCount(t, path, headerEntries, entries), putJournalCount(t, path, linked, 2), func() {}, func() {}},
		cancel:  cancel,
	}
	out := queue.channel()
	go reader.loop(ctx, follow, out)
	var got []string
	for line := range out {
		_, message, _ := strings.Cut(line.Message, ": ")
		got = append(got, message)
		line.Process(func(Line) bool { return true })
	}
	if len(got) != 1 || got[0] != "new" {
		t.Fatalf("read %q, want only the new entry", got)
	}
}
