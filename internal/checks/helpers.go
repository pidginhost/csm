package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/systemdrun"
)

// cmdTimeout bounds one external command. A variable so a test can exercise
// the real deadline without waiting two minutes for it.
var cmdTimeout = 2 * time.Minute

var systemCommandSearchDirs = []string{
	"/usr/local/sbin",
	"/usr/sbin",
	"/sbin",
	"/usr/local/bin",
	"/usr/bin",
	"/bin",
}

func hashFileContent(path string) (string, error) {
	data, err := osFS.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h[:]), nil
}

func hashBytes(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h[:])
}

// runCmd delegates to the package-level cmdExec provider.
// Check functions call runCmd; tests swap cmdExec via SetCmdRunner.
func runCmd(name string, args ...string) ([]byte, error) {
	return cmdExec.Run(name, args...)
}

func runCmdCombinedContext(parent context.Context, name string, args ...string) ([]byte, error) {
	return cmdExec.RunContext(parent, name, args...)
}

func lookupSystemCommand(name string) (string, error) {
	if strings.ContainsRune(name, os.PathSeparator) {
		return exec.LookPath(name)
	}
	path, err := exec.LookPath(name)
	if err == nil {
		return path, nil
	}
	for _, dir := range systemCommandSearchDirs {
		candidate := filepath.Join(dir, name)
		info, statErr := os.Stat(candidate)
		if statErr == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			return candidate, nil
		}
	}
	return "", err
}

func resolveSystemCommand(name string) string {
	path, err := lookupSystemCommand(name)
	if err != nil {
		return name
	}
	return path
}

// ---------------------------------------------------------------------------
// Real implementations — used by realCmd in provider.go
//
// Every caller of these helpers passes a constant system command name
// (nft, rpm, wp-cli, doveadm, systemctl, etc.) with arguments built from
// either config, filesystem state, or CSM-generated data. Nothing here
// reaches out to HTTP request bodies or webui form inputs. The gosec
// G204 suppressions below are in that trust model.
// ---------------------------------------------------------------------------

func runCmdReal(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	// #nosec G204 -- see package-level trust note above.
	out, err := systemdrun.Output(exec.CommandContext(ctx, resolveSystemCommand(name), args...))
	if ctx.Err() == context.DeadlineExceeded {
		fmt.Fprintf(os.Stderr, "Command timed out: %s %v\n", name, args)
		return nil, nil
	}
	return out, err
}

func runCmdAllowNonZeroReal(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	// #nosec G204 -- see package-level trust note above.
	out, err := systemdrun.Output(exec.CommandContext(ctx, resolveSystemCommand(name), args...))
	if ctx.Err() == context.DeadlineExceeded {
		fmt.Fprintf(os.Stderr, "Command timed out: %s %v\n", name, args)
		return nil, nil
	}
	var exitErr *exec.ExitError
	if err != nil && errors.As(err, &exitErr) {
		return out, nil
	}
	return out, err
}

// commandRefused reports whether a command ran to completion and answered with
// a failure, such as wp-cli on a tree that is not a WordPress installation or
// one whose wp-config.php fatals. The check has its answer, so the queue lost
// no work. A command that never started, was killed by a signal or ran out of
// time is still lost work.
func commandRefused(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() > 0
}

func runCmdCombinedContextReal(parent context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, cmdTimeout)
	defer cancel()

	// #nosec G204 -- see package-level trust note above.
	out, err := systemdrun.CombinedOutput(exec.CommandContext(ctx, resolveSystemCommand(name), args...))
	if ctx.Err() == context.DeadlineExceeded {
		fmt.Fprintf(os.Stderr, "Command timed out: %s %v\n", name, args)
		return nil, context.DeadlineExceeded
	}
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	return out, err
}

// runCmdStdoutContextReal runs a command with a per-call timeout and returns
// stdout only. Stderr is discarded so chatter from the child process (PHP
// warnings, MySQL deprecation notices, wp-cli plugin backtraces, ...) cannot
// poison parsers that expect JSON/URL bytes on stdout. On timeout the caller
// receives context.DeadlineExceeded rather than a silent (nil, nil), so it
// can distinguish a hung command from a legitimately empty result.
func runCmdStdoutContextReal(parent context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, cmdTimeout)
	defer cancel()

	// #nosec G204 -- see package-level trust note above.
	cmd := exec.CommandContext(ctx, resolveSystemCommand(name), args...)
	if name == "runuser" {
		// runuser starts a session of its own only for a command it gets
		// through -c. In the caller's session, an account's program could
		// open the terminal of an operator who runs CSM by hand and type in it.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	out, err := boundedOutput(cmd)
	if ctx.Err() == context.DeadlineExceeded {
		return nil, context.DeadlineExceeded
	}
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	return out, err
}

const (
	// maxServiceReplyBytes is far above any reply of the services asked.
	maxServiceReplyBytes = 4 << 20
	maxCommandStdout     = 64 << 20
	maxCommandStderr     = 4 << 20
)

var errServiceReplyTooLarge = errors.New("service reply is too large")

func readServiceReply(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxServiceReplyBytes+1))
	if len(data) > maxServiceReplyBytes {
		return nil, errServiceReplyTooLarge
	}
	return data, err
}

var errCommandOutputTooLarge = errors.New("command output is too large")

func commandOutputLimited(err error) bool {
	return errors.Is(err, errCommandOutputTooLarge) || errors.Is(err, exec.ErrWaitDelay)
}

// limitedOutput refuses a write past its limit. That closes the pipe, and a
// command that goes on writing stops.
type limitedOutput struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.buf.Len() {
		w.exceeded = true
		return 0, errCommandOutputTooLarge
	}
	return w.buf.Write(p)
}

// boundedOutput is systemdrun.Output with a limit: a command that runs as an
// account, such as WP-CLI, prints what the account chooses.
func boundedOutput(cmd *exec.Cmd) ([]byte, error) {
	stdout := &limitedOutput{limit: maxCommandStdout}
	stderr := &limitedOutput{limit: maxCommandStderr}
	// A grandchild can keep either pipe open after the command exits or
	// its context kills it. Bound the final drain as well.
	cmd.WaitDelay = time.Second
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := systemdrun.RunCmd(cmd)
	if stdout.exceeded || stderr.exceeded {
		return nil, errCommandOutputTooLarge
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		exit.Stderr = stderr.buf.Bytes()
	}
	return stdout.buf.Bytes(), err
}

func runCmdWithEnvReal(name string, args []string, extraEnv ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	// #nosec G204 -- see package-level trust note above.
	cmd := exec.CommandContext(ctx, resolveSystemCommand(name), args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := systemdrun.Output(cmd)
	if ctx.Err() == context.DeadlineExceeded {
		fmt.Fprintf(os.Stderr, "Command timed out: %s\n", name)
		return nil, nil
	}
	return out, err
}
