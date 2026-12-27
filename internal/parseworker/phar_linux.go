package parseworker

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/workerproc"
)

func splitPhar(fds []*os.File) (workerproc.Frame, []*os.File) {
	if len(fds) != 1 {
		return workerproc.Frame{Error: fmt.Sprintf("split_phar takes one descriptor, got %d", len(fds))}, nil
	}
	st, err := fds[0].Stat()
	if err != nil {
		return workerproc.Frame{Error: err.Error()}, nil
	}
	if !st.Mode().IsRegular() {
		return workerproc.Frame{Error: "split_phar descriptor is not a regular file"}, nil
	}
	data, err := io.ReadAll(io.NewSectionReader(fds[0], 0, st.Size()))
	if err != nil {
		return workerproc.Frame{Error: fmt.Sprintf("read archive: %v", err)}, nil
	}
	parts, complete := phar.Split(data, pharSpare)
	if len(parts) == 0 {
		return pharResult(true), nil
	}
	out, err := memfd("csm-phar-parts")
	if err != nil {
		return workerproc.Frame{Error: err.Error()}, nil
	}
	w := bufio.NewWriterSize(out, 64<<10)
	if err = writeParts(w, parts); err == nil {
		err = w.Flush()
	}
	if err == nil {
		err = sealFile(out)
	}
	if err != nil {
		_ = out.Close()
		return workerproc.Frame{Error: fmt.Sprintf("write archive parts: %v", err)}, nil
	}
	return pharResult(!complete), []*os.File{out}
}

func pharResult(whole bool) workerproc.Frame {
	payload, _ := json.Marshal(SplitPharResult{Whole: whole}) // One flag cannot fail to marshal.
	return workerproc.Frame{Payload: payload}
}
