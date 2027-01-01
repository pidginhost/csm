package daemon

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDecodeSensitiveFileEvent(t *testing.T) {
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, uint32(1000)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint32(5555)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint32(0x2)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint32(1)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint64(64768)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint64(123456)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint64(654321)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint64(777)); err != nil {
		t.Fatal(err)
	}
	for i := range uint32(sensitiveAncestors) {
		if err := binary.Write(&buf, binary.LittleEndian, uint64(9000+i)); err != nil {
			t.Fatal(err)
		}
		if err := binary.Write(&buf, binary.LittleEndian, [2]uint32{70 + i, i % 2}); err != nil {
			t.Fatal(err)
		}
	}
	buf.Write(append([]byte("vim"), bytes.Repeat([]byte{0}, 13)...))
	if err := binary.Write(&buf, binary.LittleEndian, [2]uint64{4242, 1500}); err != nil {
		t.Fatal(err)
	}

	got, err := decodeSensitiveFileEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.UID != 1000 || got.PID != 5555 || got.Mask != 0x2 || !got.Root {
		t.Fatalf("scalars wrong: %+v", got)
	}
	if got.Dev != 64768 || got.Ino != 123456 {
		t.Fatalf("dev/ino wrong: %+v", got)
	}
	if got.Replaced != 654321 || got.Start != 777 {
		t.Fatalf("Replaced = %d, Start = %d, want 654321 and 777", got.Replaced, got.Start)
	}
	if got.Dir != 4242 || got.Owner != 1500 {
		t.Fatalf("Dir = %d, Owner = %d, want 4242 and 1500", got.Dir, got.Owner)
	}
	if first, last := got.Ancestors[0], got.Ancestors[sensitiveAncestors-1]; first != (sensitiveAncestor{9000, 70, false}) || last != (sensitiveAncestor{9000 + sensitiveAncestors - 1, 70 + sensitiveAncestors - 1, true}) {
		t.Fatalf("Ancestors = %+v", got.Ancestors)
	}
	if got.Comm != "vim" {
		t.Fatalf("Comm = %q, want vim", got.Comm)
	}
}

func TestDecodeSensitiveFileEventShortBuffer(t *testing.T) {
	if _, err := decodeSensitiveFileEvent(make([]byte, 10)); err == nil {
		t.Fatal("expected error on short buffer")
	}
}
