package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/maillog"
)

func TestLogPositionSurvivesReopen(t *testing.T) {
	state := t.TempDir()
	name := "/var/log/" + strings.Repeat("long", 80)
	p := openLogPositions(state).source(name)
	if _, ok := p.take(); ok {
		t.Fatal("a first start found a position")
	}
	at := time.Now().Truncate(0)
	p.saveFile(7, 99, "secret-token\n", at)
	p.saveFile(7, 120, "secret-token\n", at)

	entries, err := os.ReadDir(filepath.Join(state, logPositionDir))
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries %v, %v", entries, err)
	}
	path := filepath.Join(state, logPositionDir, entries[0].Name())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := entries[0].Info(); info.Mode().Perm() != 0o600 || strings.Contains(string(data), "secret") {
		t.Fatalf("position file mode %v: %s", info.Mode(), data)
	}

	p = openLogPositions(state).source(name)
	got, ok := p.take()
	if !ok || got.Ino != 7 || got.Offset != 120 || !got.At.Equal(at) || got.Clean {
		t.Fatalf("position %+v, %v", got, ok)
	}
	if _, again := p.take(); again {
		t.Fatal("a position was handed out twice")
	}

	// A torn write is no position, and the next save repairs the file.
	if err := os.WriteFile(path, append(data[:40:40], data...), 0o600); err != nil {
		t.Fatal(err)
	}
	p = openLogPositions(state).source(name)
	if _, ok := p.take(); ok {
		t.Fatal("a damaged position was used")
	}
	p.saveLine(maillog.Line{Resume: maillog.Resume{Cursor: "s=1"}}, at)
	if got, ok := openLogPositions(state).source(name).take(); !ok || got.Cursor != "s=1" {
		t.Fatalf("after repair %+v, %v", got, ok)
	}
}

// A position that can no longer be saved is removed: an old one would have
// the next start handle lines again.
func TestLogPositionThatCannotBeSavedIsRemoved(t *testing.T) {
	state := t.TempDir()
	p := openLogPositions(state).source("log")
	p.saveFile(7, 99, "line\n", time.Now())
	if err := p.f.Close(); err != nil {
		t.Fatal(err)
	}
	p.saveFile(7, 120, "line\n", time.Now())
	if _, err := os.Stat(p.path); !os.IsNotExist(err) {
		t.Fatalf("stale position left behind: %v", err)
	}
	p.saveFile(7, 130, "line\n", time.Now())
	p.close()
	if _, ok := openLogPositions(state).source("log").take(); ok {
		t.Fatal("a stale position was used")
	}
}

func TestLogPositionsWithoutAStateDirectory(t *testing.T) {
	positions := openLogPositions("")
	p := positions.source("log")
	p.saveFile(7, 99, "line\n", time.Now())
	p.saveLine(maillog.Line{Resume: maillog.Resume{Cursor: "s=1"}}, time.Now())
	if _, ok := p.take(); ok {
		t.Fatal("a position without a state directory")
	}
	positions.dropUnused()
	positions.close()
}

// After a crash of the host, lines up to logPositionLag after the position on
// disk are taken as handled. So the disk must never trail by more.
func TestLogPositionReachesTheDiskInTime(t *testing.T) {
	p := openLogPositions(t.TempDir()).source("log")
	start := time.Now()
	for _, tc := range []struct {
		after, synced time.Duration
	}{
		{0, 0},
		{time.Second, 0},
		{logPositionLag / 2, 0},
		{logPositionLag/2 + time.Second, logPositionLag/2 + time.Second},
		{logPositionLag, logPositionLag/2 + time.Second},
		{time.Hour, time.Hour},
	} {
		at := start.Add(tc.after)
		p.saveFile(7, 99, "line\n", at)
		if want := start.Add(tc.synced); !p.synced.Equal(want) {
			t.Fatalf("saved %v after the start, disk holds %v, want %v", tc.after, p.synced.Sub(start), tc.synced)
		}
	}
}
