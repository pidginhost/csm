package daemon

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/pidginhost/csm/internal/kmitigation"
)

// unexplainedRootEventSize is sizeof(struct csm_root_event): the kernel
// mitigation prefix and a 48-byte tail.
const unexplainedRootEventSize = kmitigation.EventSize + 48

// Values match R_* and CSM_NO_ID in _unexplained_root.bpf.c.
const (
	rootReasonNoRecord     = 1
	rootReasonUserMismatch = 2
	rootReasonHelperFile   = 4
	rootReasonTableFull    = 8
	rootNoID               = 0xffffffff
)

// rootTail is struct csm_root_event after the kernel mitigation prefix.
type rootTail struct {
	TID, UID, EUID, SUID, FSUID, SubEUID, UserUID, AncUID, FileUID uint32
	FileMode                                                       uint16
	Hook, Reason                                                   uint8
	StartBootNS                                                    uint64
}

func parseRootTail(tail string) (rootTail, error) {
	var t rootTail
	if err := binary.Read(strings.NewReader(tail), binary.LittleEndian, &t); err != nil {
		return rootTail{}, fmt.Errorf("unexplained root event tail: %w", err)
	}
	return t, nil
}

// attribute names the account an event belongs to and where that uid came
// from. An escalated task holds root, so the account is the first id that
// still names a user: the account record an in-place write leaves behind,
// the real uid an euid-only raise keeps, then the first non-root ancestor.
// A helper file belongs to its owner. Zero means no user could be named.
func (t rootTail) attribute() (uint32, string) {
	if t.Reason&rootReasonHelperFile != 0 {
		return t.FileUID, "the helper file owner"
	}
	for _, c := range []struct {
		uid  uint32
		from string
	}{
		{t.UserUID, "the account record"},
		{t.UID, "the real user ID"},
		{t.AncUID, "a parent process"},
	} {
		if c.uid != 0 && c.uid != rootNoID {
			return c.uid, c.from
		}
	}
	return 0, ""
}

// decodeUnexplainedRootEvent keeps the tail in Event.Tail and sets UID to the
// attributed account, so the coalescer folds an escalated lineage under the
// account it came from.
func decodeUnexplainedRootEvent(b []byte) (kmitigation.Event, error) {
	if len(b) < unexplainedRootEventSize {
		return kmitigation.Event{}, fmt.Errorf("unexplained root event: %d bytes, want %d", len(b), unexplainedRootEventSize)
	}
	ev, err := kmitigation.DecodeEvent(b)
	if err != nil {
		return kmitigation.Event{}, err
	}
	t, err := parseRootTail(ev.Tail)
	if err != nil {
		return kmitigation.Event{}, err
	}
	ev.UID, _ = t.attribute()
	return ev, nil
}
