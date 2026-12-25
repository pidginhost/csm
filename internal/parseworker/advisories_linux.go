package parseworker

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/workerproc"
)

func readAdvisories(fds []*os.File) (workerproc.Frame, []*os.File) {
	if len(fds) != 1 {
		return workerproc.Frame{Error: fmt.Sprintf("read_advisories takes one descriptor, got %d", len(fds))}, nil
	}
	st, err := fds[0].Stat()
	if err != nil {
		return workerproc.Frame{Error: err.Error()}, nil
	}
	if !st.Mode().IsRegular() {
		return workerproc.Frame{Error: "read_advisories descriptor is not a regular file"}, nil
	}
	feed, err := advisory.ParseFeed(io.NewSectionReader(fds[0], 0, st.Size()))
	if err != nil {
		return advisoryResult(cleanText(err.Error(), maxIncomplete)), nil
	}
	fd, err := unix.MemfdCreate("csm-advisories", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return workerproc.Frame{Error: fmt.Sprintf("memfd: %v", err)}, nil
	}
	out := os.NewFile(uintptr(fd), "csm-advisories")
	if err = advisory.WriteInstalled(out, feed); err == nil {
		err = sealFile(out)
	}
	if err != nil {
		_ = out.Close()
		return workerproc.Frame{Error: fmt.Sprintf("write advisories: %v", err)}, nil
	}
	return advisoryResult(""), []*os.File{out}
}

func advisoryResult(refused string) workerproc.Frame {
	payload, _ := json.Marshal(ReadAdvisoriesResult{Refused: refused}) // One string cannot fail to marshal.
	return workerproc.Frame{Payload: payload}
}
