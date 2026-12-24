package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpoolPipelineCountsIncompleteFoldedHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "1abc-DEF-01-H")
	spool := "1abc-DEF-01-H\nalice 100 100\n\n010  Subject: start\n" + strings.Repeat(" continuation\n", 100_000)
	if err := os.WriteFile(path, []byte(spool), 0600); err != nil {
		t.Fatal(err)
	}
	m := newPHPRelayMetrics()
	before := m.SpoolReadErrors.Value()
	p := &spoolPipeline{eng: &evaluator{metrics: m}}
	p.OnFile(path)
	if got := m.SpoolReadErrors.Value() - before; got != 1 {
		t.Fatalf("read errors increased by %v", got)
	}
}
