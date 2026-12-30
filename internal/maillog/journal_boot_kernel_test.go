//go:build linux && journal && kernelintegration

package maillog

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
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
	content, _ := loggedJournal(t, ident, "one", "two")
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

	for _, c := range []struct {
		name, after string
		offsets     [2]time.Duration
		want        []string
	}{
		{"tail", "", [2]time.Duration{3 * time.Hour, -10 * time.Minute}, nil},
		{"head", JournalHead, [2]time.Duration{-2 * time.Hour, -time.Hour}, []string{earlier, earlier, boot, boot}},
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
			for i, data := range [][]byte{old, content} {
				if err := os.WriteFile(files[i], data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			j, err := sdjournal.NewJournalFromFiles(files...)
			if err != nil {
				t.Fatal(err)
			}
			if err = addJournalMatches(j, journalMatchGroups(nil, []string{ident}, nil)); err != nil {
				t.Fatal(err)
			}
			queue := NewQueue()
			reader := NewJournalReaderFor(nil, []string{ident}, queue)
			reader.StartAfter(c.after)
			follow, err := reader.place(j)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			follow.journalEntries = &steppedJournal{Journal: j, steps: []func(){func() {}, func() {}, func() {}}, cancel: cancel}
			out := queue.channel()
			go reader.loop(ctx, follow, out)
			var got []string
			for line := range out {
				got = append(got, lineBoot(line))
				line.Process(func(Line) bool { return true })
			}
			if !slices.Equal(got, c.want) {
				t.Fatalf("read entries of boots %q, want %q", got, c.want)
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
