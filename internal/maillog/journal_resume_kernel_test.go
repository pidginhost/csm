//go:build linux && journal && kernelintegration

package maillog

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// Reading continues after a saved cursor: nothing is lost or read twice, also
// when journald rotated the file that holds the entry.
func TestKernelJournalResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	run := func(args ...string) {
		t.Helper()
		if output, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", args[0], err, output)
		}
	}
	unit := fmt.Sprint("csm-resume-", time.Now().UnixNano())
	emit := func(message string) {
		t.Helper()
		run("systemd-run", "--quiet", "--wait", "--collect", "--unit="+unit, "/bin/echo", message)
		run("journalctl", "--sync")
	}
	// systemd logs about the unit under its own unit name, not this one.
	text := func(line Line) string {
		_, message, _ := strings.Cut(line.Message, "]: ")
		return message
	}
	after := func(cursor string, want ...string) string {
		t.Helper()
		lines, complete, err := ReadJournalAfter([]string{unit}, nil, nil, cursor, time.Time{}, 100, 1<<20)
		if err != nil || !complete {
			t.Fatalf("complete %v, error %v", complete, err)
		}
		var got []string
		for _, line := range lines {
			got = append(got, text(line))
			cursor = line.Resume.Cursor
		}
		if !slices.Equal(got, want) {
			t.Fatalf("read %q, want %q", got, want)
		}
		return cursor
	}

	emit("one")
	saved := after(JournalHead, "one")
	after(saved)
	emit("two")
	run("journalctl", "--rotate")
	emit("three")
	after(after(saved, "two", "three"))

	reader := NewJournalReader([]string{unit}, NewQueue())
	reader.StartAfter(saved)
	lines, err := reader.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"two", "three", "four"} {
		if want == "four" {
			emit(want)
		}
		select {
		case line, ok := <-lines:
			if !ok || text(line) != want {
				t.Fatalf("got %+v, want %q", line, want)
			}
			line.Process(func(Line) bool { return true })
		case <-ctx.Done():
			t.Fatalf("no %q", want)
		}
	}
}
