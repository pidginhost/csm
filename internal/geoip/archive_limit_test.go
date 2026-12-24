package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The database comes after a member that unpacks past the limit of the whole
// archive. The size of the wanted entry alone does not show that.
func TestExtractMMDBLimitsSkippedMembers(t *testing.T) {
	pack := func(data []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	member := func(name string, size int64) []byte {
		var buf bytes.Buffer
		if err := tar.NewWriter(&buf).WriteHeader(&tar.Header{Name: name, Size: size, Mode: 0o600, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	const chunk = 1 << 20
	zeros := pack(make([]byte, chunk))
	const chunks = maxArchiveSize/chunk + 1
	parts := []io.Reader{bytes.NewReader(pack(member("x/README.txt", chunks*chunk)))}
	for range chunks {
		parts = append(parts, bytes.NewReader(zeros))
	}
	parts = append(parts, bytes.NewReader(pack(append(member("x/GeoLite2-City.mmdb", 512), make([]byte, 512+1024)...))))

	dest := filepath.Join(t.TempDir(), "out.mmdb")
	if err := extractMMDB(io.MultiReader(parts...), dest, "GeoLite2-City"); err == nil {
		t.Error("an archive past the limit was unpacked")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Errorf("stat = %v, want no file", err)
	}
}
