package systemdrun

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// RunCmd, Output and CombinedOutput are the exec.Cmd methods of those names
// for a command that may be systemd-run. os/exec connects readers and writers
// through pipes, and systemd-run hands its stdio to PID 1 over the system bus.
// With SELinux enforcing, the EL9 and EL10 policies let neither the bus nor
// PID 1 take a service's pipe, so the unit never starts. The EL8 policy
// refuses sockets instead. All of them accept a memory-backed file.
//
// Any other command runs exactly as exec.Cmd runs it.
func RunCmd(cmd *exec.Cmd) error {
	if filepath.Base(cmd.Path) != "systemd-run" {
		return cmd.Run()
	}
	stdio, err := fileStdio(cmd)
	if err != nil {
		return err
	}
	defer stdio.close()
	// Past this point the input may be partly read, so a failure is final.
	if err = stdio.fillInput(); err != nil {
		return err
	}
	err = cmd.Run()
	if copyErr := stdio.copyOutput(); err == nil {
		err = copyErr
	}
	return err
}

// Output is RunCmd returning the command's standard output. As with
// exec.Cmd.Output, an ExitError carries standard error unless cmd captures it.
func Output(cmd *exec.Cmd) ([]byte, error) {
	if filepath.Base(cmd.Path) != "systemd-run" {
		return cmd.Output()
	}
	if cmd.Stdout != nil {
		return nil, errors.New("exec: Stdout already set")
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if cmd.Stderr != nil {
		err := RunCmd(cmd)
		return stdout.Bytes(), err
	}
	// Only read diagnostics on failure. Copying the whole file into a
	// buffer would defeat exec.Output's bound even for successful helpers.
	stderr, err := memoryFile()
	if err != nil {
		return nil, err
	}
	defer func() { _ = stderr.Close() }()
	cmd.Stderr = stderr
	err = RunCmd(cmd)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		var readErr error
		exit.Stderr, readErr = exitDiagnostics(stderr)
		if readErr != nil {
			return stdout.Bytes(), errors.Join(err, readErr)
		}
	}
	return stdout.Bytes(), err
}

// Match exec.Cmd.Output's prefix and suffix without moving the unit's offset.
func exitDiagnostics(f *os.File) ([]byte, error) {
	const keep = 32 << 10
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if size <= 2*keep {
		return io.ReadAll(io.NewSectionReader(f, 0, size))
	}
	msg := fmt.Sprintf("\n... omitting %d bytes ...\n", size-2*keep)
	buf := make([]byte, 2*keep+len(msg))
	if _, err = f.ReadAt(buf[:keep], 0); err != nil {
		return nil, err
	}
	copy(buf[keep:], msg)
	_, err = f.ReadAt(buf[keep+len(msg):], size-keep)
	return buf, err
}

// CombinedOutput is RunCmd returning standard output and standard error.
func CombinedOutput(cmd *exec.Cmd) ([]byte, error) {
	if filepath.Base(cmd.Path) != "systemd-run" {
		return cmd.CombinedOutput()
	}
	if cmd.Stdout != nil {
		return nil, errors.New("exec: Stdout already set")
	}
	if cmd.Stderr != nil {
		return nil, errors.New("exec: Stderr already set")
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := RunCmd(cmd)
	return out.Bytes(), err
}

type fileOutput struct {
	file *os.File
	dst  io.Writer
}

type stdioFiles struct {
	files    []*os.File
	input    *os.File
	inputSrc io.Reader
	outputs  []fileOutput
}

// fileStdio replaces cmd's readers and writers with files. On error cmd is
// left as it was, with its input unread.
func fileStdio(cmd *exec.Cmd) (_ *stdioFiles, err error) {
	// Explicit pipes are *os.File too. Copying one synchronously could
	// block forever on a peer waiting for the command to start.
	for _, stream := range []any{cmd.Stdin, cmd.Stdout, cmd.Stderr} {
		if f, ok := stream.(*os.File); ok {
			info, statErr := f.Stat()
			if statErr != nil {
				return nil, statErr
			}
			if info.Mode()&os.ModeNamedPipe != 0 {
				return nil, errors.New("systemdrun: cannot pass a pipe to systemd-run")
			}
		}
	}
	s := &stdioFiles{}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	stdout, err := s.output(cmd.Stdout)
	if err != nil {
		return nil, err
	}
	var stderr io.Writer
	if needsFile(cmd.Stderr) && sameWriter(cmd.Stderr, cmd.Stdout) {
		// One file keeps the two streams in the order they were written.
		stderr = stdout
	} else if stderr, err = s.output(cmd.Stderr); err != nil {
		return nil, err
	}
	stdin := cmd.Stdin
	if needsFile(stdin) {
		if s.input, err = s.newFile(); err != nil {
			return nil, err
		}
		s.inputSrc, stdin = cmd.Stdin, s.input
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return s, nil
}

func (s *stdioFiles) fillInput() error {
	if s.input == nil {
		return nil
	}
	if _, err := io.Copy(s.input, s.inputSrc); err != nil {
		return err
	}
	_, err := s.input.Seek(0, io.SeekStart)
	return err
}

func (s *stdioFiles) newFile() (*os.File, error) {
	f, err := memoryFile()
	if err != nil {
		return nil, err
	}
	s.files = append(s.files, f)
	return f, nil
}

// output returns the writer to give the command in place of dst.
func (s *stdioFiles) output(dst io.Writer) (io.Writer, error) {
	if !needsFile(dst) {
		return dst, nil
	}
	f, err := s.newFile()
	if err != nil {
		return nil, err
	}
	s.outputs = append(s.outputs, fileOutput{f, dst})
	return f, nil
}

// needsFile reports whether os/exec would connect stream through a pipe.
func needsFile(stream any) bool {
	if stream == nil {
		return false
	}
	_, isFile := stream.(*os.File)
	return !isFile
}

func sameWriter(a, b io.Writer) (same bool) {
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

// copyOutput hands the captured output to the writers cmd was given. The
// offset belongs to the unit, which may still be writing, so it is not moved.
func (s *stdioFiles) copyOutput() error {
	var errs []error
	for _, out := range s.outputs {
		info, err := out.file.Stat()
		if err == nil {
			_, err = io.Copy(out.dst, io.NewSectionReader(out.file, 0, info.Size()))
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *stdioFiles) close() {
	for _, f := range s.files {
		_ = f.Close()
	}
}
