package kmitigation

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestDecodeEventLayout(t *testing.T) {
	b := make([]byte, EventSize)
	binary.LittleEndian.PutUint32(b[0:4], 2)
	binary.LittleEndian.PutUint32(b[4:8], 1001)
	binary.LittleEndian.PutUint32(b[8:12], 4242)
	binary.LittleEndian.PutUint32(b[12:16], 1)
	copy(b[16:32], "php-fpm")
	copy(b[32:48], "bash")
	copy(b[48:304], "/usr/bin/php")

	before := time.Now()
	ev, err := DecodeEvent(b)
	after := time.Now()
	if err != nil {
		t.Fatal(err)
	}
	want := Event{Verdict: VerdictRefused, UID: 1001, PID: 4242, PPID: 1, Comm: "php-fpm", ParentComm: "bash", Exe: "/usr/bin/php"}
	got := ev
	got.SeenAt = time.Time{}
	if got != want {
		t.Fatalf("DecodeEvent = %+v, want %+v", got, want)
	}
	if ev.SeenAt.Before(before) || ev.SeenAt.After(after) {
		t.Fatalf("SeenAt = %v, want between %v and %v", ev.SeenAt, before, after)
	}
}

func TestDecodeEventFullWidthStrings(t *testing.T) {
	b := make([]byte, EventSize)
	for i := 16; i < EventSize; i++ {
		b[i] = 'a'
	}
	ev, err := DecodeEvent(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Comm) != 16 || len(ev.ParentComm) != 16 || len(ev.Exe) != 256 {
		t.Fatalf("unterminated fields leaked across bounds: comm=%d parent=%d exe=%d", len(ev.Comm), len(ev.ParentComm), len(ev.Exe))
	}
}

func TestDecodeEventKeepsTail(t *testing.T) {
	b := make([]byte, EventSize+40)
	binary.LittleEndian.PutUint32(b[8:12], 4242)
	for i := EventSize; i < len(b); i++ {
		b[i] = byte(i)
	}
	want := string(b[EventSize:])

	ev, err := DecodeEvent(b)
	if err != nil {
		t.Fatal(err)
	}
	// The ring reader reuses its sample buffer, so Tail must not alias it.
	for i := EventSize; i < len(b); i++ {
		b[i] = 0
	}
	if ev.Tail != want || len(ev.Tail) != 40 {
		t.Fatalf("Tail = %x (%d bytes), want %x", ev.Tail, len(ev.Tail), want)
	}
	if ev.PID != 4242 {
		t.Fatalf("PID = %d, want 4242: the prefix must decode as before", ev.PID)
	}
}

func TestDecodeEventPrefixOnlyHasNoTail(t *testing.T) {
	ev, err := DecodeEvent(make([]byte, EventSize))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Tail != "" {
		t.Fatalf("Tail = %q, want empty for a bare csm_kmit_event", ev.Tail)
	}
}

func TestDecodeEventShortBuffer(t *testing.T) {
	if _, err := DecodeEvent(make([]byte, EventSize-1)); err == nil {
		t.Fatal("DecodeEvent accepted a short buffer")
	}
}

func TestVerdictRefusedOnlyForTwo(t *testing.T) {
	for _, v := range []Verdict{0, 1, 3, 0xffffffff} {
		if v.Refused() {
			t.Errorf("Verdict(%d).Refused() = true, want false", v)
		}
	}
	if !VerdictRefused.Refused() {
		t.Error("VerdictRefused.Refused() = false")
	}
	if VerdictObserved != 1 || VerdictRefused != 2 {
		t.Fatalf("verdict values = %d/%d, want 1/2 to match the BPF header", VerdictObserved, VerdictRefused)
	}
}
