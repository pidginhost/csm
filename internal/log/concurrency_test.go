package log

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

// Loggers derived from one handler share its writer.
func TestDerivedLoggersWriteWholeLines(t *testing.T) {
	var out bytes.Buffer
	root := slog.New(NewTextHandler(&out, slog.LevelInfo))
	const workers, lines = 8, 200
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			logger := root.With("worker", worker)
			for i := range lines {
				logger.Info("line", "n", i)
			}
		})
	}
	wg.Wait()
	got := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(got) != workers*lines {
		t.Fatalf("%d lines, want %d", len(got), workers*lines)
	}
	for _, line := range got {
		if !strings.HasPrefix(line, "[") || strings.Count(line, "worker=") != 1 || strings.Count(line, "n=") != 1 {
			t.Fatalf("mixed line %q", line)
		}
	}
}
