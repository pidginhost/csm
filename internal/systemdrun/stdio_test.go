package systemdrun

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/sourcewalk"
)

// fakeSystemdRun is a shell script named systemd-run that runs body.
func fakeSystemdRun(t *testing.T, body string) *exec.Cmd {
	t.Helper()
	path := filepath.Join(t.TempDir(), "systemd-run")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return exec.Command(path)
}

const refusePipes = `for fd in 0 1 2; do if [ -p /dev/fd/$fd ]; then echo "fd $fd is a pipe" >&2; exit 9; fi; done; `

// The policies of EL9 and EL10 refuse a service's pipe on its way to PID 1.
func TestSystemdRunGetsNoPipes(t *testing.T) {
	input := strings.Repeat("input ", 200_000)
	cmd := fakeSystemdRun(t, refusePipes+"cat")
	cmd.Stdin = strings.NewReader(input)
	if out, err := Output(cmd); err != nil || string(out) != input {
		t.Fatalf("Output: %d bytes, %v", len(out), err)
	}

	cmd = fakeSystemdRun(t, refusePipes+"echo one; echo two >&2; echo three")
	if out, err := CombinedOutput(cmd); err != nil || string(out) != "one\ntwo\nthree\n" {
		t.Fatalf("CombinedOutput: %q, %v", out, err)
	}

	var stderr bytes.Buffer
	cmd = fakeSystemdRun(t, refusePipes+"echo ignored; echo reason >&2")
	cmd.Stderr = &stderr
	if err := RunCmd(cmd); err != nil || stderr.String() != "reason\n" {
		t.Fatalf("RunCmd: %q, %v", stderr.String(), err)
	}
}

func TestOutputKeepsExitStatusAndStderr(t *testing.T) {
	out, err := Output(fakeSystemdRun(t, "echo partial; echo broken >&2; exit 75"))
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 75 || string(exit.Stderr) != "broken\n" || string(out) != "partial\n" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestOutputBoundsExitDiagnostics(t *testing.T) {
	const body = "printf start >&2; head -c 100000 /dev/zero >&2; printf end >&2; exit 7"
	diagnostics := func(out []byte, err error) []byte {
		t.Helper()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 7 || len(out) != 0 {
			t.Fatalf("stdout size=%d err=%v", len(out), err)
		}
		return exit.Stderr
	}
	want := diagnostics(exec.Command("sh", "-c", body).Output())
	for _, cmd := range []*exec.Cmd{exec.Command("sh", "-c", body), fakeSystemdRun(t, body)} {
		got := diagnostics(Output(cmd))
		if !bytes.Equal(got, want) {
			t.Errorf("%s: got %d bytes, want exec.Output's %d bytes including both ends", cmd.Path, len(got), len(want))
		}
	}
}

func TestOutputRejectsConfiguredStreamsBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		run    func(*exec.Cmd) ([]byte, error)
		stream string
	}{{Output, "Stdout"}, {CombinedOutput, "Stdout"}, {CombinedOutput, "Stderr"}} {
		cmd := fakeSystemdRun(t, "exit 0")
		var buf bytes.Buffer
		if tc.stream == "Stdout" {
			cmd.Stdout = &buf
		} else {
			cmd.Stderr = &buf
		}
		if _, err := tc.run(cmd); err == nil || !strings.Contains(err.Error(), tc.stream) || cmd.Process != nil {
			t.Errorf("configured %s: err=%v started=%t", tc.stream, err, cmd.Process != nil)
		}
	}
}

func TestRunCmdRejectsExplicitPipes(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for _, stream := range []string{"stdin", "stdout", "stderr"} {
		cmd := fakeSystemdRun(t, "exit 0")
		switch stream {
		case "stdin":
			cmd.Stdin = r
		case "stdout":
			cmd.Stdout = w
		case "stderr":
			cmd.Stderr = w
		}
		if err := RunCmd(cmd); err == nil || cmd.Process != nil {
			t.Errorf("%s pipe: err=%v started=%t", stream, err, cmd.Process != nil)
		}
	}
}

type failingReader struct{ sent bool }

func (r *failingReader) Read(p []byte) (int, error) {
	if r.sent {
		return 0, errors.New("input lost")
	}
	r.sent = true
	return copy(p, "half"), nil
}

// A helper that acts on half its input is worse than one that never runs.
func TestFailedInputNeverRunsTheCommand(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	cmd := fakeSystemdRun(t, "touch '"+marker+"'")
	cmd.Stdin = &failingReader{}
	if err := RunCmd(cmd); err == nil || !strings.Contains(err.Error(), "input lost") {
		t.Fatalf("err = %v, want the input failure", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the command ran on partial input: %v", err)
	}
}

func TestOtherCommandsKeepTheirPipes(t *testing.T) {
	cmd := exec.Command("sh", "-c", "[ -p /dev/fd/1 ] && cat")
	cmd.Stdin = strings.NewReader("text")
	if out, err := Output(cmd); err != nil || string(out) != "text" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

// exec.Cmd's own methods give systemd-run pipes.
func TestUnitCallersUseRunCmd(t *testing.T) {
	methods := regexp.MustCompile(`(cmd|\.\.\.\))\.(Run|Output|CombinedOutput|StdinPipe|StdoutPipe|StderrPipe)\(\)`)
	checked := 0
	for _, root := range []string{"..", "../../cmd"} {
		err := filepath.WalkDir(root, sourcewalk.IgnoreVanished(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil || !bytes.Contains(data, []byte(`internal/systemdrun"`)) {
				return err
			}
			checked++
			if m := methods.Find(data); m != nil {
				t.Errorf("%s calls %s; use systemdrun.RunCmd, Output or CombinedOutput", path, m)
			}
			return nil
		}))
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked == 0 {
		t.Fatal("no systemdrun callers found")
	}
}
