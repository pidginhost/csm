package systemdrun

import (
	"bytes"
	"errors"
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
		// Pipes still work wherever no policy refuses them.
		return cmd.Run()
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
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	capture := cmd.Stderr == nil
	if capture {
		cmd.Stderr = &stderr
	}
	err := RunCmd(cmd)
	var exit *exec.ExitError
	if capture && errors.As(err, &exit) {
		exit.Stderr = stderr.Bytes()
	}
	return stdout.Bytes(), err
}

// CombinedOutput is RunCmd returning standard output and standard error.
func CombinedOutput(cmd *exec.Cmd) ([]byte, error) {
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
	s := &stdioFiles{}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	stdin, stdout, stderr := cmd.Stdin, cmd.Stdout, cmd.Stderr
	if stdout, err = s.output(cmd.Stdout); err != nil {
		return nil, err
	}
	if needsFile(cmd.Stderr) && sameWriter(cmd.Stderr, cmd.Stdout) {
		// One file keeps the two streams in the order they were written.
		stderr = stdout
	} else if stderr, err = s.output(cmd.Stderr); err != nil {
		return nil, err
	}
	if needsFile(cmd.Stdin) {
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
