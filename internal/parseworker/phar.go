package parseworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/workerproc"
)

// OpSplitPhar splits a PHP archive into its parts. The request carries the
// archive as its one descriptor; the reply carries the parts as a sealed memfd
// (see writeParts), or no descriptor when there are none.
const OpSplitPhar = "split_phar"

// SplitPharResult is the split_phar reply. Whole says that the parts are not
// all there is, so the archive has to be scanned as one piece too.
type SplitPharResult struct {
	Whole bool `json:"whole"`
}

// pharTimeout bounds one split including a cold start, because a realtime scan
// waits for it. Only tests in slowed-down builds change it.
var pharTimeout = 3 * time.Second

const (
	// pharSpare is what a small archive may unpack to. The YAML rules run in
	// the daemon and take seconds for a megabyte of source.
	pharSpare = 256 << 10
	// maxPartLabel covers the longest member name quoted in full.
	maxPartLabel = 1024
	// Each part adds one 26-byte header and a label to the unpacked data.
	maxPartsOverhead = (phar.MaxMembers + 3) * (maxPartLabel + 26)
	// maxPartsReply stays below the worker's 64 MiB file size limit.
	maxPartsReply = phar.MaxUnpacked + maxPartsOverhead
)

// partHead precedes each part's label and unpacked bytes. Unpacked is 0 for a
// part that is not compressed, and otherwise one more than its length.
type partHead struct {
	Start, End, Unpacked uint64
	Label                uint16
}

// SplitPhar is phar.Split in the worker. It reports false for any failure of
// the worker too. Parts that are said to be complete are checked to cover data,
// so a worker taken over by one archive cannot leave a piece out unnoticed.
func (l *Lister) SplitPhar(data []byte) (parts []phar.Part, complete bool) {
	f, err := bodyFile(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), pharTimeout)
	defer cancel()
	_, fds, err := l.proc.TryCall(ctx, workerproc.Frame{Op: OpSplitPhar}, []*os.File{f},
		func(reply workerproc.Frame, fds []*os.File) (bool, error) {
			var res struct {
				Whole *bool `json:"whole"`
			}
			dec := json.NewDecoder(bytes.NewReader(reply.Payload))
			dec.DisallowUnknownFields()
			if decodeErr := dec.Decode(&res); decodeErr != nil {
				return false, fmt.Errorf("split_phar reply: %w", decodeErr)
			}
			if res.Whole == nil {
				return false, errors.New("split_phar reply: missing decision")
			}
			if *res.Whole && len(fds) == 0 {
				return false, nil
			}
			limit := phar.UnpackLimit(uint64(len(data)), pharSpare)
			raw, readErr := readSealed(fds, int64(maxPartsOverhead+limit))
			if readErr != nil {
				return false, readErr
			}
			parts, readErr = readParts(raw, uint64(len(data)), !*res.Whole)
			if readErr != nil {
				return false, readErr
			}
			complete = !*res.Whole
			if !validPartLabels(parts, complete) {
				return false, errors.New("split_phar reply: invalid archive labels")
			}
			return false, nil
		})
	if err != nil {
		return nil, false
	}
	for _, fd := range fds {
		_ = fd.Close()
	}
	return parts, complete
}

// Only an incomplete split can have duplicate names or embedded NULs.
func validPartLabels(parts []phar.Part, complete bool) bool {
	if len(parts) < 2 || parts[0].Label != "stub" || parts[0].Unpacked != nil || parts[1].Label != "file list" || parts[1].Unpacked != nil {
		return false
	}
	members := parts[2:]
	if n := len(members); n != 0 && members[n-1].Label == "signature" && members[n-1].Unpacked == nil {
		members = members[:n-1]
	}
	if len(members) > phar.MaxMembers {
		return false
	}
	seen := map[string]bool{}
	for _, p := range members {
		name := p.MemberName()
		if name == "" || complete && (seen[name] || strings.IndexByte(name, 0) >= 0) {
			return false
		}
		seen[name] = true
	}
	return true
}

func writeParts(w io.Writer, parts []phar.Part) error {
	for _, p := range parts {
		head := partHead{Start: uint64(p.Start), End: uint64(p.End), Label: uint16(len(p.Label))} // #nosec G115 -- offsets are positive and Split bounds the label.
		if p.Unpacked != nil {
			head.Unpacked = uint64(len(p.Unpacked)) + 1
		}
		if err := binary.Write(w, binary.BigEndian, head); err != nil {
			return err
		}
		if _, err := io.WriteString(w, p.Label); err != nil {
			return err
		}
		if _, err := w.Write(p.Unpacked); err != nil {
			return err
		}
	}
	return nil
}

// readParts decodes what writeParts wrote about an archive of size bytes, all
// of which complete parts have to cover. The parts share raw's memory.
func readParts(raw []byte, size uint64, complete bool) ([]phar.Part, error) {
	var parts []phar.Part
	var at uint64
	unpacked, limit := 0, phar.UnpackLimit(size, pharSpare)
	for headLen := binary.Size(partHead{}); len(raw) > 0; {
		if len(parts) >= phar.MaxMembers+3 {
			return nil, errors.New("too many archive parts")
		}
		var head partHead
		if _, err := binary.Decode(raw, binary.BigEndian, &head); err != nil {
			return nil, fmt.Errorf("archive part %d: %w", len(parts), err)
		}
		raw = raw[headLen:]
		if head.Start != at || head.End <= at || head.End > size {
			return nil, fmt.Errorf("archive part %d covers bytes %d to %d, want it to start at %d of %d", len(parts), head.Start, head.End, at, size)
		}
		at = head.End
		label := raw[:min(len(raw), int(head.Label))]
		raw = raw[len(label):]
		if len(label) == 0 || len(label) != int(head.Label) || len(label) > maxPartLabel || bytes.ContainsFunc(label, func(r rune) bool { return r < ' ' || r > '~' }) {
			return nil, fmt.Errorf("archive part %d has an invalid label", len(parts))
		}
		p := phar.Part{Label: string(label), Start: int(head.Start), End: int(head.End)} // #nosec G115 -- at most size, the length of a slice.
		if head.Unpacked > 0 {
			n := head.Unpacked - 1
			if n > uint64(len(raw)) {
				return nil, fmt.Errorf("archive part %d is cut short", len(parts))
			}
			p.Unpacked, raw = raw[:n:n], raw[n:]
			unpacked += len(p.Unpacked)
			if unpacked > limit {
				return nil, errors.New("archive parts exceed unpacked size limit")
			}
		}
		parts = append(parts, p)
	}
	if len(parts) == 0 || complete && at != size {
		return nil, fmt.Errorf("archive parts end at %d of %d bytes", at, size)
	}
	return parts, nil
}
