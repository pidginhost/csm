package kmitigation

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"
)

// Verdict is what the kernel did with the call an entry saw. Values match
// CSM_KMIT_OBSERVED and CSM_KMIT_REFUSED in csm_kmitigation.h.
type Verdict uint32

const (
	VerdictObserved Verdict = 1
	VerdictRefused  Verdict = 2
)

// Refused reports whether the kernel refused the call. Any value other than
// VerdictRefused, including zero, reads as observed so a malformed event can
// never claim a refusal that did not happen.
func (v Verdict) Refused() bool { return v == VerdictRefused }

// Event is one decoded struct csm_kmit_event.
type Event struct {
	Verdict    Verdict
	UID        uint32
	PID        uint32
	PPID       uint32
	Comm       string
	ParentComm string
	Exe        string
	SeenAt     time.Time
	Tail       string // bytes after the 304-byte prefix, for monitors that extend the event
}

// EventSize is sizeof(struct csm_kmit_event).
const EventSize = 304

// DecodeEvent unpacks struct csm_kmit_event and stamps the detection time.
// Bytes past the prefix land in Tail as a copy, so the caller may reuse b.
func DecodeEvent(b []byte) (Event, error) {
	if len(b) < EventSize {
		return Event{}, fmt.Errorf("kernel mitigation event: %d bytes, want %d", len(b), EventSize)
	}
	return Event{
		Verdict:    Verdict(binary.LittleEndian.Uint32(b[0:4])),
		UID:        binary.LittleEndian.Uint32(b[4:8]),
		PID:        binary.LittleEndian.Uint32(b[8:12]),
		PPID:       binary.LittleEndian.Uint32(b[12:16]),
		Comm:       cString(b[16:32]),
		ParentComm: cString(b[32:48]),
		Exe:        cString(b[48:304]),
		SeenAt:     time.Now(),
		Tail:       string(b[EventSize:]),
	}, nil
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
