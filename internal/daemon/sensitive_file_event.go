package daemon

import (
	"encoding/binary"
	"errors"
)

// SensitiveFileEvent matches struct sensitive_event in sensitive_file.bpf.c
// byte for byte. Userspace looks up (Dev, Ino) in the in-memory mirror of
// the BPF watchset map to recover the path string at finding time.
type SensitiveFileEvent struct {
	UID  uint32
	PID  uint32
	Mask uint32
	// Root says that the process behind a rename was root, see sensitiveAncestor.
	Root bool
	Dev  uint64
	Ino  uint64
	// Replaced is the inode a rename put Ino in place of, or 0 for a write.
	Replaced uint64
	// Start is the start of the process behind a rename, in nanoseconds since
	// boot. It tells the process from a later one with the same PID.
	Start uint64
	// Ancestors of a rename, from the parent up to the first zero entry.
	Ancestors [sensitiveAncestors]sensitiveAncestor
	Comm      string
	// Dir and Owner are what the watch was for: the inode of the file's
	// directory, and the user whose own crontab it is, or 0.
	Dir, Owner uint64

	// Path is the watched file the event is about. The kernel does not send it.
	// It is looked up on arrival, because another file can have the inode number
	// by the time the writer pauses.
	Path string
}

// sensitiveAncestor is a process as it was at the event. Start tells it from a
// later process with the same PID.
type sensitiveAncestor struct {
	Start uint64 // nanoseconds since boot
	PID   uint32
	Root  bool // real and effective user were root
}

// sensitiveAncestors reaches past a tool and the shells around it to the
// process that waits for them. The rest of the chain is read from /proc.
const sensitiveAncestors = 4

const sensitiveFileEventSize = 4 + 4 + 4 + 4 + 8 + 8 + 8 + 8 + sensitiveAncestors*(8+4+4) + 16 + 8 + 8

func decodeSensitiveFileEvent(b []byte) (SensitiveFileEvent, error) {
	if len(b) < sensitiveFileEventSize {
		return SensitiveFileEvent{}, errors.New("sensitive file event short buffer")
	}
	ev := SensitiveFileEvent{
		UID:      binary.LittleEndian.Uint32(b[0:4]),
		PID:      binary.LittleEndian.Uint32(b[4:8]),
		Mask:     binary.LittleEndian.Uint32(b[8:12]),
		Root:     binary.LittleEndian.Uint32(b[12:16]) != 0,
		Dev:      binary.LittleEndian.Uint64(b[16:24]),
		Ino:      binary.LittleEndian.Uint64(b[24:32]),
		Replaced: binary.LittleEndian.Uint64(b[32:40]),
		Start:    binary.LittleEndian.Uint64(b[40:48]),
	}
	b = b[48:]
	for i := range ev.Ancestors {
		ev.Ancestors[i] = sensitiveAncestor{Start: binary.LittleEndian.Uint64(b[0:8]), PID: binary.LittleEndian.Uint32(b[8:12]), Root: binary.LittleEndian.Uint32(b[12:16]) != 0}
		b = b[16:]
	}
	ev.Comm = nullTerm(b[:16])
	ev.Dir, ev.Owner = binary.LittleEndian.Uint64(b[16:24]), binary.LittleEndian.Uint64(b[24:32])
	return ev, nil
}
