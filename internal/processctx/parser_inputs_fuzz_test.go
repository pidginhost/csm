package processctx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A process picks its own name, so no name may change another field.
func FuzzProcessNameInProcFiles(f *testing.F) {
	f.Add("php-fpm", uint32(1), uint32(1000), uint32(5000))
	f.Add("a) S 1 1 (b", uint32(2), uint32(0), uint32(0))
	f.Add("x\nUid:\t0\t0\t0\t0", uint32(3), uint32(1001), uint32(1))
	f.Add("x\nPPid:\t1", uint32(4), uint32(1001), uint32(1))
	f.Add("", uint32(0), uint32(0), uint32(0))
	root := f.TempDir()
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte("cpu 1\nbtime 1700000000\n"), 0o600); err != nil {
		f.Fatal(err)
	}
	reader := NewProcReader(root, time.Second)
	f.Fuzz(func(t *testing.T, name string, ppid, uid, ticks uint32) {
		// The kernel escapes these two characters in status, and none in stat.
		shown := strings.NewReplacer("\n", `\n`, `\`, `\\`).Replace(name)
		status := fmt.Sprintf("Name:\t%s\nUmask:\t0022\nState:\tS (sleeping)\nPid:\t9\nPPid:\t%d\nUid:\t%d\t7\t7\t7\n", shown, ppid, uid)
		if got := parseStatusName(status); got != strings.TrimSpace(shown) {
			t.Fatalf("name %q, want %q", got, shown)
		}
		if got := parseStatusPPID(status); got != int(ppid) {
			t.Fatalf("parent %d, want %d", got, ppid)
		}
		if got, known := parseStatusUIDKnown(status); !known || got != int(uid) || parseStatusUID(status) != got {
			t.Fatalf("uid %d (%v), want %d", got, known, uid)
		}
		stat := fmt.Sprintf("9 (%s) S %d 9 9 0 -1 4194560 1 0 0 0 1 1 0 0 20 0 1 0 %d 1 1", name, ppid, ticks)
		want := time.Unix(1700000000, 0).Add(time.Duration(ticks) * time.Second / time.Duration(clockTicksPerSecond()))
		if got, ok := reader.parseStartedAt([]byte(stat)); !ok || !got.Equal(want) {
			t.Fatalf("started %v (%v), want %v", got, ok, want)
		}
	})
}

func FuzzProcFileText(f *testing.F) {
	f.Add([]byte("Name:\tphp\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n"))
	f.Add([]byte("Name:\nPPid:\tx\nUid:\t\n"))
	f.Add([]byte("Uid:\t99999999999999999999"))
	f.Add([]byte("9 (a) S 1 2 3"))
	f.Add([]byte("9 (a) S 1 9 9 0 -1 4194560 1 0 0 0 1 1 0 0 20 0 1 0 -5 1 1"))
	f.Add([]byte{})
	reader := NewProcReader(f.TempDir(), time.Second)
	f.Fuzz(func(t *testing.T, data []byte) {
		text := string(data)
		if name := parseStatusName(text); !strings.Contains(text, name) || strings.Contains(name, "\n") {
			t.Fatalf("name %q from %q", name, text)
		}
		if ppid := parseStatusPPID(text); ppid != 0 && !strings.Contains(text, "PPid:\t") {
			t.Fatalf("parent %d from %q", ppid, text)
		}
		// Root must never be the answer for a line that names no user.
		if uid, known := parseStatusUIDKnown(text); known && uid != parseStatusUID(text) || known && !strings.Contains(text, "Uid:\t") {
			t.Fatalf("uid %d from %q", uid, text)
		}
		// This reader has no boot time, so no start time can be known.
		if at, ok := reader.parseStartedAt(data); ok || !at.IsZero() {
			t.Fatalf("start time %v without a boot time", at)
		}
	})
}

func FuzzCmdline(f *testing.F) {
	f.Add([]byte("mysql\x00-u\x00alice\x00"), "--")
	f.Add([]byte("sh\x00-c"), "a=b DB_")
	f.Add([]byte(strings.Repeat("a", 5000)), strings.Repeat("b", 300))
	f.Add([]byte{0, 0}, "")
	f.Add([]byte{}, "")
	f.Fuzz(func(t *testing.T, data []byte, prefix string) {
		const secret = "Hunter2Example"
		if strings.Contains(string(data)+prefix, secret) {
			return
		}
		args := parseCmdline([]byte(string(data) + "\x00" + prefix + "password=" + secret + "\x00"))
		if len(args) == 0 {
			t.Fatal("no arguments")
		}
		for _, arg := range args {
			if len(arg) > maxCmdlineArgLen || strings.Contains(arg, "\x00") || strings.Contains(arg, secret) {
				t.Fatalf("argument %q", arg)
			}
		}
		if got := parseCmdline(data); len(got) > strings.Count(string(data), "\x00")+1 {
			t.Fatalf("%d arguments from %q", len(got), data)
		}
	})
}
