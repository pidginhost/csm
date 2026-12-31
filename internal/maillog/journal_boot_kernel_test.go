//go:build linux && journal && kernelintegration

package maillog

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-systemd/v22/sdjournal"
)

// In a container, a sandboxed service can see the host's boot id while
// journald records the container's. The reader still delivers.
func TestKernelJournalOtherBootView(t *testing.T) {
	const view = "/proc/sys/kernel/random/boot_id"
	if os.Getenv("CSM_BOOT_VIEW") == "" {
		fake := filepath.Join(t.TempDir(), "boot_id")
		if err := os.WriteFile(fake, []byte("01234567-89ab-4def-8123-456789abcdef\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// A new process, because libsystemd remembers the id it read.
		cmd := exec.CommandContext(t.Context(), "unshare", "--mount", "sh", "-c",
			`mount --bind "$1" "$2" && exec "$3" -test.run='^TestKernelJournalOtherBootView$'`, "sh", fake, view, os.Args[0])
		cmd.Env = append(os.Environ(), "CSM_BOOT_VIEW=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		return
	}
	ident := fmt.Sprint("csm-view-", time.Now().UnixNano())
	lines, err := NewJournalReaderFor(nil, []string{ident}, NewQueue()).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if output, err := exec.CommandContext(t.Context(), "logger", "--socket-errors=on", "-t", ident, "live").CombinedOutput(); err != nil {
		t.Fatalf("logger: %v: %s", err, output)
	}
	select {
	case line, ok := <-lines:
		if !ok || !strings.Contains(line.Message, ident) {
			t.Fatalf("got %+v", line)
		}
		line.Process(func(Line) bool { return true })
	case <-time.After(10 * time.Second):
		t.Fatal("the new entry was not delivered")
	}
}

// Entries from before a reboot are read when the start asks for them. They are
// never read again as new ones, also when the clock was wrong and corrected.
func TestKernelJournalEarlierBoot(t *testing.T) {
	ident := fmt.Sprint("csm-boot-", time.Now().UnixNano())
	content, linked := loggedJournal(t, ident, "one", "two")
	logged, err := ReadJournalTail(nil, []string{ident}, nil, 2)
	if err != nil || len(logged) != 2 {
		t.Fatalf("read %+v, %v", logged, err)
	}
	boot := lineBoot(logged[0])
	rawBoot, err := hex.DecodeString(boot)
	if err != nil || len(rawBoot) != 16 {
		t.Fatalf("boot id %q: %v", boot, err)
	}
	earlier := strings.Repeat("ab", 16)
	sequence, _, _ := strings.Cut(logged[0].Resume.Cursor, ";b=")
	normal := [2]time.Duration{-2 * time.Hour, -time.Hour}
	corrected := [2]time.Duration{3 * time.Hour, -10 * time.Minute}
	ahead := [2]time.Duration{time.Hour, 2 * time.Hour}
	boots := map[string]string{earlier: "previous", boot: "current"}

	for _, c := range []struct {
		name, after                string
		previous                   uint64
		rotated, delayed, hideInit bool
		offsets                    [2]time.Duration
		want                       []string
	}{
		{name: "tail", offsets: corrected},
		{name: "head", after: JournalHead, offsets: normal, want: []string{"previous one", "previous two", "current one", "current two"}},
		{name: "head after clock correction", after: JournalHead, offsets: corrected, want: []string{"previous one", "previous two", "current one", "current two"}},
		{name: "current cursor", after: logged[0].Resume.Cursor, offsets: corrected, want: []string{"current two"}},
		{name: "current cursor by sequence", after: sequence, offsets: corrected, want: []string{"current two"}},
		{name: "saved entry reappears", after: logged[1].Resume.Cursor, offsets: corrected, delayed: true},
		{name: "earlier cursor", previous: 1, offsets: normal, want: []string{"previous two", "current one", "current two"}},
		{name: "earlier cursor after clock correction", previous: 1, offsets: corrected, want: []string{"previous two", "current one", "current two"}},
		{name: "cursor gone", previous: 1, rotated: true, offsets: normal, want: []string{"current one", "current two"}},
		{name: "earlier tail with clock ahead", previous: 2, delayed: true, offsets: ahead, want: []string{"current two"}},
		{name: "cursor gone and init hidden", previous: 1, rotated: true, delayed: true, hideInit: true, offsets: ahead, want: []string{"current two"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			old := bytes.ReplaceAll(content, rawBoot, bytes.Repeat([]byte{0xab}, 16))
			old = bytes.ReplaceAll(old, []byte("_BOOT_ID="+boot), []byte("_BOOT_ID="+earlier))
			copy(old[headerSequence:], "another sequence")
			for i, line := range logged {
				at := line.Position.ObservedAt
				old = bytes.ReplaceAll(old, microseconds(at), microseconds(at.Add(c.offsets[i])))
			}
			dir := t.TempDir()
			files := []string{filepath.Join(dir, "old.journal"), filepath.Join(dir, "current.journal")}
			current := content
			steps := []func(){func() {}, func() {}, func() {}}
			if c.delayed {
				// The first entry already existed at attachment. The second
				// becomes visible after the first end of the journal.
				current = bytes.Clone(content)
				binary.LittleEndian.PutUint64(current[linked:], 1)
				steps[0] = putJournalCount(t, files[1], linked, 2)
			}
			for i, data := range [][]byte{old, current} {
				if err := os.WriteFile(files[i], data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			after := c.after
			if c.previous != 0 {
				prev, err := sdjournal.NewJournalFromFiles(files[0])
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = prev.Close() }()
				if err = prev.AddMatch("SYSLOG_IDENTIFIER=" + ident); err != nil {
					t.Fatal(err)
				}
				if n, nextErr := prev.NextSkip(c.previous); nextErr != nil || n != c.previous {
					t.Fatalf("entry %d of previous boot: %d, %v", c.previous, n, nextErr)
				}
				after, err = prev.GetCursor()
				if err != nil {
					t.Fatal(err)
				}
				if c.rotated {
					files = files[1:]
				}
			}
			j, err := sdjournal.NewJournalFromFiles(files...)
			if err != nil {
				t.Fatal(err)
			}
			if err = addJournalMatches(j, journalMatchGroups(nil, []string{ident}, nil)); err != nil {
				_ = j.Close()
				t.Fatal(err)
			}
			queue := NewQueue()
			reader := NewJournalReaderFor(nil, []string{ident}, queue)
			reader.StartAfter(after)
			if c.hideInit {
				proc := journalProcPath
				journalProcPath = t.TempDir()
				_, err = reader.place(j)
				journalProcPath = proc
				if !errors.Is(err, os.ErrNotExist) {
					_ = j.Close()
					t.Fatalf("expected a retry while init was hidden, got %v", err)
				}
			}
			follow, err := reader.place(j)
			if err != nil {
				_ = j.Close()
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			follow.journalEntries = &steppedJournal{Journal: j, steps: steps, cancel: cancel}
			out := queue.channel()
			go reader.loop(ctx, follow, out)
			var got []string
			for line := range out {
				_, message, _ := strings.Cut(line.Message, ": ")
				got = append(got, boots[lineBoot(line)]+" "+message)
				line.Process(func(Line) bool { return true })
			}
			// systemd versions differ on which boot comes first. Keep
			// the delivery order within each boot.
			if after == JournalHead && c.offsets == corrected {
				slices.SortStableFunc(got, func(a, b string) int {
					left, _, _ := strings.Cut(a, " ")
					right, _, _ := strings.Cut(b, " ")
					return strings.Compare(right, left)
				})
			}
			if !slices.Equal(got, c.want) {
				t.Fatalf("read %q, want %q", got, c.want)
			}
		})
	}
}

func lineBoot(line Line) string {
	_, boot, _ := strings.Cut(line.Resume.Cursor, ";b=")
	boot, _, _ = strings.Cut(boot, ";")
	return boot
}

func microseconds(at time.Time) []byte {
	return binary.LittleEndian.AppendUint64(nil, uint64(at.UnixMicro()))
}
