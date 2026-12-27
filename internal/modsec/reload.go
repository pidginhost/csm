package modsec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Var so tests can use a short limit.
var reloadTimeout = 30 * time.Second

// Reload executes the configured web server reload command.
// Returns combined stdout+stderr output and any error.
func Reload(command string) (string, error) {
	if command == "" {
		return "", errors.New("reload command is empty")
	}

	ctx, cancel := context.WithTimeout(context.Background(), reloadTimeout)
	defer cancel()

	// Run through shell to support compound commands, quoted paths, etc.
	// #nosec G204 -- `command` is the operator-configured reload command
	// from csm.yaml (e.g. "apachectl graceful"), loaded at daemon startup
	// from a root-owned config. Not webui-settable.
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	// The limit must also stop children the shell waits for.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	output := string(out)

	// ErrWaitDelay means the command succeeded, but a server it started still
	// holds the output pipe.
	if err == nil || errors.Is(err, exec.ErrWaitDelay) {
		return output, nil
	}
	if ctx.Err() == context.DeadlineExceeded {
		return output, fmt.Errorf("reload timed out after %v", reloadTimeout)
	}
	return output, fmt.Errorf("reload failed: %w (output: %s)", err, output)
}
