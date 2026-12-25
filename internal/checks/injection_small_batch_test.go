package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fileContentHash — osFS.ReadFile + sha256.

func TestFileContentHashSuccess(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "file.txt")
	if err := os.WriteFile(path, []byte("hello world"), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := fileContentHash(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Known sha256("hello world")
	want := "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
	if got != want {
		t.Errorf("hash = %q, want %q", got, want)
	}
}

func TestFileContentHashMissingFileReturnsError(t *testing.T) {
	withMockOS(t, &mockOS{
		readFile: func(string) ([]byte, error) { return nil, errors.New("nope") },
	})
	_, err := fileContentHash("/whatever")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

// fixKillAndQuarantine dispatcher branches (no actual kills).

func TestFixKillAndQuarantineEmptyPath(t *testing.T) {
	withSimulatedProcessSignal(t)
	res := fixKillAndQuarantine(context.Background(), "", "PID: 123")
	if res.Success || !strings.Contains(res.Error, "could not extract") {
		t.Errorf("empty path should error, got %+v", res)
	}
}

func TestFixKillAndQuarantineNoPIDProceedsToQuarantine(t *testing.T) {
	withSimulatedProcessSignal(t)
	// No "PID:" in details → extractPID returns empty → skip kill, go
	// straight to fixQuarantine. With an invalid path fixQuarantine
	// will still error (path not under allowed roots), surfacing the
	// path-validation error rather than panicking.
	res := fixKillAndQuarantine(context.Background(), "/etc/passwd", "no pid info here")
	if res.Success {
		t.Errorf("expected path-validation failure, got Success")
	}
}

func TestFixKillAndQuarantineLowPIDSkipsKill(t *testing.T) {
	withSimulatedProcessSignal(t)
	// pidInt must be > 1 to attempt kill. PID=0 or PID=1 skip the Kill
	// call but still proceed to fixQuarantine. With an outside-root path
	// fixQuarantine errors, but we must not have crashed.
	res := fixKillAndQuarantine(context.Background(), "/etc/passwd", "PID: 1")
	if res.Success {
		t.Errorf("expected error, got Success")
	}
}
