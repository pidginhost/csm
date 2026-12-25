package parseworker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/workerproc"
)

func memfd(name string) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, fmt.Errorf("memfd: %w", err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

// bodyFile copies body, unread, to a descriptor a worker can be given.
func bodyFile(body io.Reader) (*os.File, error) {
	f, err := memfd("csm-remote-body")
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(f, body); err != nil {
		_ = f.Close()
		return nil, err
	}
	// A worker must not be able to grow or change daemon-owned input.
	if err := sealFile(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func parseRemote(req workerproc.Frame, fds []*os.File) (workerproc.Frame, []*os.File) {
	if len(fds) != 1 {
		return workerproc.Frame{Error: fmt.Sprintf("parse_remote takes one descriptor, got %d", len(fds))}, nil
	}
	var args remotedata.Request
	dec := json.NewDecoder(bytes.NewReader(req.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&args); err != nil {
		return workerproc.Frame{Error: fmt.Sprintf("parse_remote arguments: %v", err)}, nil
	}
	st, err := fds[0].Stat()
	if err != nil {
		return workerproc.Frame{Error: err.Error()}, nil
	}
	if !st.Mode().IsRegular() {
		return workerproc.Frame{Error: "parse_remote descriptor is not a regular file"}, nil
	}
	reply, err := remotedata.Parse(args, io.NewSectionReader(fds[0], 0, st.Size()))
	if err != nil {
		reason := remotedata.CleanText(err.Error())
		if reason == "" {
			reason = "unreadable"
		}
		return remoteResult(reason), nil
	}
	out, err := memfd("csm-remote-reply")
	if err != nil {
		return workerproc.Frame{Error: err.Error()}, nil
	}
	if _, err = out.Write(reply); err == nil {
		err = sealFile(out)
	}
	if err != nil {
		_ = out.Close()
		return workerproc.Frame{Error: fmt.Sprintf("write remote reply: %v", err)}, nil
	}
	return remoteResult(""), []*os.File{out}
}

func remoteResult(refused string) workerproc.Frame {
	payload, _ := json.Marshal(ParseRemoteResult{Refused: refused}) // One string cannot fail to marshal.
	return workerproc.Frame{Payload: payload}
}
