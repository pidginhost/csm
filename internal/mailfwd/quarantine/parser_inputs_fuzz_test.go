package quarantine

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func FuzzHeldHeaderBlock(f *testing.F) {
	f.Add([]byte("Subject: hi\r\nX-CSM-Reasons: a,b\r\n\r\nbody\r\n\r\n"))
	f.Add([]byte("Subject: no body"))
	f.Add([]byte("\r\r\nbody"))
	f.Add([]byte("a: b\n \n\nbody\n\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, message []byte) {
		block, err := readHeaderBlock(bytes.NewReader(message))
		end := headerBlockEnd(message)
		if err != nil {
			if block != nil || end <= maxHeaderBlock {
				t.Fatalf("refused a block of %d bytes: %v", end, err)
			}
			return
		}
		// Listing a message and releasing it must see the same headers.
		if len(block) > maxHeaderBlock || !bytes.Equal(block, message[:end]) {
			t.Fatalf("block %q, want %q", block, message[:end])
		}
	})
}

func FuzzHeldReasons(f *testing.F) {
	for _, header := range []string{"spam,bulk", " spam , ,bulk,", ",", " ", ""} {
		f.Add(header)
	}
	f.Fuzz(func(t *testing.T, header string) {
		reasons := splitReasons(header)
		for _, reason := range reasons {
			if reason == "" || strings.Contains(reason, ",") || strings.TrimSpace(reason) != reason || !strings.Contains(header, reason) {
				t.Fatalf("reason %q from %q", reason, header)
			}
		}
		if again := splitReasons(strings.Join(reasons, ",")); !slices.Equal(again, reasons) {
			t.Fatalf("%q stored again reads as %q", reasons, again)
		}
	})
}
