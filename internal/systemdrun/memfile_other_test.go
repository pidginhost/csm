//go:build !linux

package systemdrun

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestStdioSetupFailureDoesNotLaunchWithPipes(t *testing.T) {
	cmd := fakeSystemdRun(t, "exit 0")
	input := bytes.NewBufferString("request")
	cmd.Stdin = input
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	if err := RunCmd(cmd); !errors.Is(err, fs.ErrNotExist) || cmd.Process != nil || input.String() != "request" {
		t.Fatalf("setup error=%v started=%t input length=%d", err, cmd.Process != nil, input.Len())
	}
}

func TestUnlinkFailureClosesStdioFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "stdio")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.Name()); err != nil {
		t.Fatal(err)
	}
	if got, err := unlinkStdio(f); got != nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got %v, %v, want only the unlink error", got, err)
	}
	if _, err := f.Stat(); !errors.Is(err, fs.ErrClosed) {
		t.Fatalf("descriptor still open after unlink failure: %v", err)
	}
}
