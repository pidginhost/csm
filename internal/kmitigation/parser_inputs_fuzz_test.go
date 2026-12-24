package kmitigation

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzMitigationEvent(f *testing.F) {
	event := make([]byte, EventSize)
	event[0] = byte(VerdictRefused)
	copy(event[16:], "sh")
	copy(event[32:], "php-fpm")
	copy(event[48:], "/home/alice/x")
	f.Add(event)
	f.Add(append(bytes.Repeat([]byte("a"), EventSize), "tail\x00"...))
	f.Add(event[:EventSize-1])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		event, err := DecodeEvent(b)
		if (err == nil) != (len(b) >= EventSize) {
			t.Fatalf("%d bytes: %v", len(b), err)
		}
		if err != nil {
			if event != (Event{}) {
				t.Fatalf("%+v with error %v", event, err)
			}
			return
		}
		for _, text := range []string{event.Comm, event.ParentComm, event.Exe} {
			if strings.ContainsRune(text, 0) || !bytes.Contains(b[:EventSize], []byte(text)) {
				t.Fatalf("text %q is no field of the event", text)
			}
		}
		if event.Tail != string(b[EventSize:]) {
			t.Fatalf("tail %q", event.Tail)
		}
	})
}
