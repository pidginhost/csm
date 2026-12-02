package daemon

import (
	"encoding/binary"
	"reflect"
	"testing"

	bpfprog "github.com/pidginhost/csm/internal/daemon/unexplained_root_bpfprog"
	"github.com/pidginhost/csm/internal/kmitigation"
)

// rootEventBytes lays out struct csm_root_event by hand at the offsets the
// design pins, so the test fails if the decoder reads a field from anywhere
// else.
func rootEventBytes(tail rootTail) []byte {
	b := make([]byte, 352)
	le := binary.LittleEndian
	le.PutUint32(b[0:4], uint32(kmitigation.VerdictObserved))
	le.PutUint32(b[4:8], tail.UID)
	le.PutUint32(b[8:12], 4242)
	le.PutUint32(b[12:16], 4200)
	copy(b[16:32], "sh")
	copy(b[32:48], "php-fpm")
	copy(b[48:304], "sh")
	le.PutUint32(b[304:], tail.TID)
	le.PutUint32(b[308:], tail.UID)
	le.PutUint32(b[312:], tail.EUID)
	le.PutUint32(b[316:], tail.SUID)
	le.PutUint32(b[320:], tail.FSUID)
	le.PutUint32(b[324:], tail.SubEUID)
	le.PutUint32(b[328:], tail.UserUID)
	le.PutUint32(b[332:], tail.AncUID)
	le.PutUint32(b[336:], tail.FileUID)
	le.PutUint16(b[340:], tail.FileMode)
	b[342] = tail.Hook
	b[343] = tail.Reason
	le.PutUint64(b[344:], tail.StartBootNS)
	return b
}

func TestUnexplainedRootEventMatchesKernelLayout(t *testing.T) {
	var gen bpfprog.UnexplainedRootCsmRootEvent
	if unexplainedRootEventSize != 352 || binary.Size(gen) != unexplainedRootEventSize {
		t.Fatalf("event size = %d, generated struct = %d, want 352", unexplainedRootEventSize, binary.Size(gen))
	}
	if binary.Size(rootTail{}) != unexplainedRootEventSize-kmitigation.EventSize {
		t.Fatalf("rootTail = %d bytes, want %d", binary.Size(rootTail{}), unexplainedRootEventSize-kmitigation.EventSize)
	}
	typ := reflect.TypeOf(gen)
	for name, off := range map[string]uintptr{
		"Tid": 304, "Uid": 308, "Euid": 312, "Suid": 316, "Fsuid": 320, "SubEuid": 324,
		"UserUid": 328, "AncUid": 332, "FileUid": 336, "FileMode": 340, "Hook": 342, "Reason": 343, "StartBootNs": 344,
	} {
		f, ok := typ.FieldByName(name)
		if !ok || f.Offset != off {
			t.Errorf("generated field %s at %d (found=%v), want %d", name, f.Offset, ok, off)
		}
	}
}

func TestDecodeUnexplainedRootEventReadsTail(t *testing.T) {
	want := rootTail{
		StartBootNS: 12345678901234, TID: 4243, UID: 1001, EUID: 0, SUID: 1002, FSUID: 1003, SubEUID: 1004,
		UserUID: 1005, AncUID: 1006, FileUID: 1007, FileMode: 0o4755, Hook: 3, Reason: 1 | 8,
	}
	ev, err := decodeUnexplainedRootEvent(rootEventBytes(want))
	if err != nil {
		t.Fatal(err)
	}
	if ev.PID != 4242 || ev.PPID != 4200 || ev.Comm != "sh" || ev.ParentComm != "php-fpm" || ev.Exe != "sh" {
		t.Fatalf("prefix = %+v", ev)
	}
	got, err := parseRootTail(ev.Tail)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("tail = %+v, want %+v", got, want)
	}
	if ev.UID != 1005 {
		t.Fatalf("UID = %d, want the attributed account 1005", ev.UID)
	}
}

func TestDecodeUnexplainedRootEventRefusesShortBuffers(t *testing.T) {
	for _, n := range []int{0, kmitigation.EventSize, unexplainedRootEventSize - 1} {
		if _, err := decodeUnexplainedRootEvent(make([]byte, n)); err == nil {
			t.Errorf("accepted a %d-byte event", n)
		}
	}
	if _, err := parseRootTail("short"); err == nil {
		t.Error("parseRootTail accepted a short tail")
	}
}

func TestUnexplainedRootAttribution(t *testing.T) {
	const none = 0xffffffff
	for _, tc := range []struct {
		name     string
		tail     rootTail
		wantUID  uint32
		wantFrom string
	}{
		{
			name:    "in-place uid write keeps the account record",
			tail:    rootTail{UID: 0, EUID: 0, SUID: 0, FSUID: 0, UserUID: 1001, AncUID: 1002, FileUID: none, Hook: 1, Reason: 1 | 2},
			wantUID: 1001, wantFrom: "the account record",
		},
		{
			name:    "euid-only raise",
			tail:    rootTail{UID: 1001, EUID: 0, SUID: 1001, FSUID: 0, UserUID: 1001, AncUID: 1002, FileUID: none, Hook: 4, Reason: 1},
			wantUID: 1001, wantFrom: "the account record",
		},
		{
			name:    "euid-only raise without the account field",
			tail:    rootTail{UID: 1001, EUID: 0, SUID: 1001, FSUID: 0, UserUID: none, AncUID: 1002, FileUID: none, Hook: 4, Reason: 1},
			wantUID: 1001, wantFrom: "the real user ID",
		},
		{
			name:    "commit_creds(prepare_kernel_cred) shape",
			tail:    rootTail{UserUID: 0, AncUID: 1003, FileUID: none, Hook: 2, Reason: 1},
			wantUID: 1003, wantFrom: "a parent process",
		},
		{
			name:    "helper file owner wins over the root helper process",
			tail:    rootTail{UserUID: 0, AncUID: none, FileUID: 1001, FileMode: 0o755, Hook: 6, Reason: 4},
			wantUID: 1001, wantFrom: "the helper file owner",
		},
		{
			name:    "all root",
			tail:    rootTail{UserUID: 0, AncUID: none, FileUID: none, Hook: 5, Reason: 1},
			wantUID: 0, wantFrom: "",
		},
		{
			name:    "missing ids never attribute",
			tail:    rootTail{UID: 0, UserUID: none, AncUID: none, FileUID: none, Hook: 4, Reason: 1},
			wantUID: 0, wantFrom: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uid, from := tc.tail.attribute()
			if uid != tc.wantUID || from != tc.wantFrom {
				t.Fatalf("attribute() = %d %q, want %d %q", uid, from, tc.wantUID, tc.wantFrom)
			}
			ev, err := decodeUnexplainedRootEvent(rootEventBytes(tc.tail))
			if err != nil {
				t.Fatal(err)
			}
			if ev.UID != tc.wantUID {
				t.Fatalf("decoded UID = %d, want %d", ev.UID, tc.wantUID)
			}
		})
	}
}
