package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
)

func writeActionLines(t *testing.T, path string, records ...actionlog.Record) {
	t.Helper()
	var buf bytes.Buffer
	for _, rec := range records {
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// A rotation must not hide the older half of a --since window, so the reader
// reads the rotated file first and the current one after it.
func TestReadActionLogSpansARotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "actions.jsonl")
	now := time.Now().UTC()

	writeActionLines(t, path+".1", actionlog.Record{Op: "respond.block_ip", Timestamp: now.Add(-2 * time.Hour), Target: "192.0.2.1"})
	writeActionLines(t, path, actionlog.Record{Op: "respond.kill_process", Timestamp: now.Add(-time.Minute), Target: "pid 9"})

	got, err := readActionLog(path, actionFilter{limit: 50})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("records = %d, want 2", len(got))
	}
	if got[0].Op != "respond.block_ip" || got[1].Op != "respond.kill_process" {
		t.Fatalf("records out of order: %s then %s", got[0].Op, got[1].Op)
	}
}

func TestReadActionLogAppliesSinceAndOpFilters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "actions.jsonl")
	now := time.Now().UTC()

	writeActionLines(t, path,
		actionlog.Record{Op: "respond.block_ip", Timestamp: now.Add(-48 * time.Hour), Target: "192.0.2.1"},
		actionlog.Record{Op: "respond.block_ip", Timestamp: now.Add(-time.Hour), Target: "192.0.2.2"},
		actionlog.Record{Op: "respond.quarantine_file", Timestamp: now.Add(-time.Hour), Target: "/home/a/x.php"},
	)

	got, err := readActionLog(path, actionFilter{since: now.Add(-24 * time.Hour), op: "respond.block_ip", limit: 50})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 1 || got[0].Target != "192.0.2.2" {
		t.Fatalf("records = %+v, want only the recent block", got)
	}
}

// A crash can leave a half-written final line. That must cost the last record,
// not the whole file.
func TestReadActionLogSurvivesATruncatedFinalLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "actions.jsonl")
	if err := os.WriteFile(path, []byte(`{"v":1,"op":"respond.block_ip","target":"192.0.2.1"}`+"\n"+`{"v":1,"op":"respo`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	got, err := readActionLog(path, actionFilter{limit: 50})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 1 || got[0].Target != "192.0.2.1" {
		t.Fatalf("records = %+v, want the one complete record", got)
	}
}

func TestReadActionLogWithNoFileIsNotAnError(t *testing.T) {
	got, err := readActionLog(filepath.Join(t.TempDir(), "actions.jsonl"), actionFilter{limit: 50})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("records = %d, want 0", len(got))
	}
}

func TestWriteActionsSaysSoWhenThereAreNone(t *testing.T) {
	var buf bytes.Buffer
	if err := writeActions(&buf, nil, false); err != nil {
		t.Fatalf("write: %v", err)
	}
	if !strings.Contains(buf.String(), "No actions recorded") {
		t.Fatalf("output = %q, want an explicit empty message", buf.String())
	}
}

func TestWriteActionsJSONEmitsOneRecordPerLine(t *testing.T) {
	var buf bytes.Buffer
	records := []actionlog.Record{
		{Op: "respond.block_ip", Target: "192.0.2.1"},
		{Op: "respond.kill_process", Target: "pid 9"},
	}
	if err := writeActions(&buf, records, true); err != nil {
		t.Fatalf("write: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	for _, line := range lines {
		var rec actionlog.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("line is not JSON: %v", err)
		}
	}
}

func TestReadActionLogHandlesLargeActionReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.jsonl")
	sink := actionlog.NewFileSink(func() string { return path }, nil)
	if err := sink.Write(actionlog.Record{Op: "respond.clean_file", Reason: strings.Repeat("a", 5*1024*1024), Result: actionlog.Applied}); err != nil {
		t.Fatal(err)
	}
	records, err := readActionLog(path, actionFilter{limit: 50})
	if err != nil || len(records) != 1 {
		t.Fatalf("large reason hides action history: records=%d error=%v", len(records), err)
	}
	if len(records[0].Reason) > 8192 || !strings.HasSuffix(records[0].Reason, "[truncated]") {
		t.Fatalf("unbounded or silently truncated reason: length=%d", len(records[0].Reason))
	}
}

func TestReadActionLogWaitsForRotationToFinish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.jsonl")
	writeActionLines(t, path, actionlog.Record{Target: "before rotation"})
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	type result struct {
		records []actionlog.Record
		err     error
	}
	done := make(chan result, 1)
	go func() {
		records, readErr := readActionLog(path, actionFilter{limit: 50})
		done <- result{records, readErr}
	}()
	select {
	case got := <-done:
		t.Fatalf("reader crossed an unfinished rotation: records=%+v error=%v", got.records, got.err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	writeActionLines(t, path, actionlog.Record{Target: "after rotation"})
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.err != nil || len(got.records) != 2 || got.records[0].Target != "before rotation" || got.records[1].Target != "after rotation" {
			t.Fatalf("incomplete rotation snapshot: records=%+v error=%v", got.records, got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("reader did not resume after rotation")
	}
}

// Runs the real command in a child process, because it exits on a bad flag.
func TestActionsChild(t *testing.T) {
	raw := os.Getenv("CSM_TEST_ACTIONS_ARGS")
	if raw == "" {
		t.Skip("runs only as a child process")
	}
	if err := json.Unmarshal([]byte(raw), &os.Args); err != nil {
		t.Fatal(err)
	}
	runActions()
	os.Exit(0)
}

func TestActionsRefusesMissingExplicitConfig(t *testing.T) {
	raw, _ := json.Marshal([]string{"csm", "actions", "--config", filepath.Join(t.TempDir(), "missing.yaml"), "--since", "24h"})
	cmd := exec.Command(os.Args[0], "-test.run=^TestActionsChild$")
	cmd.Env = append(os.Environ(), "CSM_TEST_ACTIONS_ARGS="+string(raw))
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(diagnostics.String(), "missing.yaml") {
		t.Fatal("actions must report the missing config instead of reading another log")
	}
}

// A window the operator names is shown whole; only a plain list is cut.
func TestActionsSinceShowsTheWholeWindow(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "csm.yaml")
	if err := os.WriteFile(cfg, []byte("hostname: h.example.test\nstate_path: "+dir+"\nalerts:\n  audit_log:\n    file:\n      path: "+filepath.Join(dir, "audit.jsonl")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var recs []actionlog.Record
	for i := 0; i < 60; i++ {
		recs = append(recs, actionlog.Record{Op: "respond.quarantine_file", Timestamp: now.Add(time.Duration(i-60) * time.Minute), Target: fmt.Sprintf("/home/a/%d.php", i)})
	}
	writeActionLines(t, actionlog.DefaultPath(dir), recs...)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"--since", "24h"}, 60},
		{[]string{"--since", "24h", "--op", "respond.quarantine_file"}, 60},
		{[]string{"--since", "24h", "--op", "respond.kill_process"}, 0},
		{[]string{"--since", "0001-01-01T00:00:00Z"}, 60},
		{[]string{"--op", "respond.quarantine_file", "--since", "24h", "--limit", "5"}, 5},
		{[]string{"--op", "respond.quarantine_file", "--limit", "5", "--since", "24h"}, 5},
		{nil, 50},
		{[]string{"--op", "respond.quarantine_file"}, 50},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			raw, _ := json.Marshal(append([]string{"csm", "actions", "--json", "--config=" + cfg}, tc.args...))
			cmd := exec.Command(os.Args[0], "-test.run=^TestActionsChild$")
			cmd.Env = append(os.Environ(), "CSM_TEST_ACTIONS_ARGS="+string(raw))
			var out, errOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errOut
			var exitErr *exec.ExitError
			if err := cmd.Run(); err != nil && !errors.As(err, &exitErr) {
				t.Fatal(err)
			}
			if got := strings.Count(out.String(), "\n"); cmd.ProcessState.ExitCode() != 0 || got != tc.want {
				t.Errorf("exit %d, %d records, stderr %q, want %d records", cmd.ProcessState.ExitCode(), got, errOut.String(), tc.want)
			}
		})
	}
}
