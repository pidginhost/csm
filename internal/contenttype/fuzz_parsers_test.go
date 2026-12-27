package contenttype

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func FuzzPHARMetadata(f *testing.F) {
	f.Add([]byte("short"))
	f.Add([]byte("\x13\x00\x00\x00\x01\x00\x00\x00\x11\x10\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00x"))
	f.Fuzz(func(t *testing.T, manifest []byte) {
		body := append([]byte("<?php __HALT_COMPILER(); ?>\r\n"), manifest...)
		sum := sha256.Sum256(body)
		data := binary.LittleEndian.AppendUint32(append(body, sum[:]...), 3)
		data = append(data, "GBMB"...)
		if metadata := ParsePHARMetadata(data); !bytes.Contains(manifest, metadata) {
			t.Fatal("metadata outside the manifest")
		}
		data[len(body)] ^= 1
		if ParsePHARMetadata(data) != nil {
			t.Fatal("accepted a changed archive")
		}
	})
}
