package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const maxQueryOutput = 16 << 20

var (
	errQuerySize   = errors.New("package query exceeds size limit")
	errQueryStatus = errors.New("exit status")
)

// queryLines returns the tool's non-empty output lines, untranslated. What the
// tool says on stderr is dropped: a plugin that does not load prints there on
// every successful query, and a message can quote a repository address with a
// password in it.
func queryLines(ctx context.Context, name string, args ...string) ([]string, error) {
	out, err := runPackageQuery(ctx, name, args...)
	if err != nil {
		return nil, queryError(name, err)
	}
	return packageOutputLines(out)
}

func packageOutputLines(out []byte) ([]string, error) {
	if len(out) > maxQueryOutput {
		return nil, errQuerySize
	}
	var lines []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if len(line) > 64<<10 {
			return nil, errQuerySize
		}
		if strings.TrimSpace(line) != "" {
			if len(lines) >= 250000 {
				return nil, errQuerySize
			}
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// Enforce the limit on the pipe. A post-run length check would let a
// large package database exhaust daemon memory before parsing starts.
type packageOutput struct {
	buf       bytes.Buffer
	cancel    context.CancelFunc
	oversized bool
}

func (w *packageOutput) Write(p []byte) (int, error) {
	if len(p) > maxQueryOutput-w.buf.Len() {
		w.oversized = true
		w.cancel()
		return 0, errQuerySize
	}
	return w.buf.Write(p)
}

func runPackageQuery(ctx context.Context, name string, args ...string) ([]byte, error) {
	return packageQueryOutput(ctx, nil, name, args...)
}

// Ownership checks need the negative answers on stderr. Keep that stream
// separate from package names and never include it in errors or logs.
func packageQueryOutput(ctx context.Context, diagnostics *packageOutput, name string, args ...string) ([]byte, error) {
	if _, production := cmdExec.(realCmd); !production {
		out, err := cmdExec.RunContextStdout(ctx, name, args...)
		var exit *exec.ExitError
		if diagnostics != nil && errors.As(err, &exit) {
			diagnostics.buf.Write(exit.Stderr)
		}
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	// #nosec G204 -- fixed package tools, validated package names, no shell.
	cmd := exec.CommandContext(ctx, resolveSystemCommand(name), args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "PYTHONDONTWRITEBYTECODE=1")
	out := packageOutput{cancel: cancel}
	cmd.Stdout = &out
	if diagnostics != nil {
		diagnostics.cancel = cancel
		cmd.Stderr = diagnostics
	}
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if out.oversized || diagnostics != nil && diagnostics.oversized {
		return nil, errQuerySize
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out.buf.Bytes(), err
}

func queryError(tool string, err error) error {
	if code := packageExitCode(err); code > 0 {
		return fmt.Errorf("%s: %w %d", tool, errQueryStatus, code)
	}
	for _, safe := range []error{context.DeadlineExceeded, context.Canceled, errQuerySize} {
		if errors.Is(err, safe) {
			return fmt.Errorf("%s: %w", tool, safe)
		}
	}
	return errors.New(tool + " failed")
}
