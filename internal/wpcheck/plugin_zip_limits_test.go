package wpcheck

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/zipdir"
)

func fetchTestPluginZip(t *testing.T, body []byte) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	_, err := fetchPluginChecksumsFromURL(srv.URL+"/bomb.zip", "bomb")
	return err
}

// Every entry stays below the entry cap. Only their sum is a bomb.
func TestFetchPluginChecksumsLimitsTheUnpackedTotal(t *testing.T) {
	var one bytes.Buffer
	zw := zip.NewWriter(&one)
	w, err := zw.Create("bomb/a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(make([]byte, maxPluginZipBytes)); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(one.Bytes()), int64(one.Len()))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := zr.File[0].OpenRaw()
	if err != nil {
		t.Fatal(err)
	}
	packed, err := io.ReadAll(raw)
	if err != nil {
		t.Fatal(err)
	}

	var bomb bytes.Buffer
	zw = zip.NewWriter(&bomb)
	for i := range maxPluginUnpackedBytes/maxPluginZipBytes + 1 {
		header := zr.File[0].FileHeader
		header.Name = fmt.Sprintf("bomb/%d", i)
		if w, err = zw.CreateRaw(&header); err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(packed); err != nil {
			t.Fatal(err)
		}
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = fetchTestPluginZip(t, bomb.Bytes()); err == nil || !strings.Contains(err.Error(), "unpacked size") {
		t.Errorf("err = %v, want the unpacked size refused", err)
	}
}

// archive/zip counts records modulo 65536 and ignores the size the end record
// gives, so the listing it loads can be larger than the archive says.
func TestPluginZipListingMatchesItsEndRecord(t *testing.T) {
	build := func(entries int, comment string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for i := range entries {
			if _, err := zw.CreateRaw(&zip.FileHeader{Name: fmt.Sprintf("bomb/%d", i)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.SetComment(comment); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	const small = 3
	plain := build(small, "")
	end := len(plain) - zipdir.EndLen
	if _, err := pluginZipChecksums(plain, "bomb"); err != nil {
		t.Fatalf("a sound archive: %v", err)
	}

	understated := bytes.Clone(plain)
	size := binary.LittleEndian.Uint32(understated[end+12:])
	binary.LittleEndian.PutUint32(understated[end+12:], size-1)

	// More than 65535 records make a zip64 archive. Keep only its records and
	// give them a plain end record with the count modulo 65536.
	many := build(1<<16+small, "")
	dir, err := zipdir.Read(bytes.NewReader(many), int64(len(many)), maxPluginZipDirectoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := bytes.Clone(many[:dir.Offset+dir.Size])
	record := bytes.Clone(plain[end:])
	binary.LittleEndian.PutUint32(record[12:], uint32(dir.Size))
	binary.LittleEndian.PutUint32(record[16:], uint32(dir.Offset))
	wrapped = append(wrapped, record...)

	decoy := build(small, string(plain[end:])+"x")

	for name, body := range map[string][]byte{"understated size": understated, "wrapped count": wrapped, "end record in the comment": decoy} {
		t.Run(name, func(t *testing.T) {
			if got, err := pluginZipChecksums(body, "bomb"); !errors.Is(err, zipdir.ErrFormat) {
				t.Errorf("%d checksums, err = %v, want the listing refused", len(got), err)
			}
		})
	}
}

func TestFetchPluginChecksumsLimitsTheDirectory(t *testing.T) {
	var bomb bytes.Buffer
	zw := zip.NewWriter(&bomb)
	name := "bomb/" + strings.Repeat("d", 60000)
	for i := range maxPluginZipDirectoryBytes/60000 + 1 {
		if _, err := zw.CreateRaw(&zip.FileHeader{Name: fmt.Sprintf("%s%d", name, i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fetchTestPluginZip(t, bomb.Bytes()); err == nil || !strings.Contains(err.Error(), "scan limit") {
		t.Errorf("err = %v, want the directory refused", err)
	}
}

// A valid archive ending at the download ceiling is only a prefix if
// another byte follows it. Avoid allocating the padding on the server.
func TestPluginRejectsPartialDownload(t *testing.T) {
	var plain bytes.Buffer
	zw := zip.NewWriter(&plain)
	if _, err := zw.Create("kit/a"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.(http.Flusher).Flush()
		block := make([]byte, 64<<10)
		for left := maxPluginZipBytes - plain.Len(); left > 0; left -= len(block) {
			if _, err := w.Write(block[:min(len(block), left)]); err != nil {
				return
			}
		}
		_, _ = w.Write(plain.Bytes())
		_, _ = w.Write([]byte("x"))
	}))
	defer srv.Close()
	if sums, err := fetchPluginChecksumsFromURL(srv.URL, "kit"); err == nil || sums != nil {
		t.Errorf("accepted a partial download with %d entries", len(sums))
	}
}

// This archive stays well below both absolute limits.
func TestPluginZipExpansionRatio(t *testing.T) {
	const size = 1_000_000
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("kit/data")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if buf.Len()*100 >= size {
		t.Fatal("fixture no longer crosses the ratio limit")
	}
	if got, err := pluginZipChecksums(buf.Bytes(), "kit"); err == nil || !strings.Contains(err.Error(), "ratio") || got != nil {
		t.Fatalf("got %d checksums and %v", len(got), err)
	}
	// A ZIP comment contributes to the total download size.
	data := buf.Bytes()
	padding := size/100 - len(data)
	binary.LittleEndian.PutUint16(data[len(data)-2:], uint16(padding))
	data = append(data, make([]byte, padding)...)
	if got, err := pluginZipChecksums(data, "kit"); err != nil || len(got) != 1 || got["data"] == "" {
		t.Fatalf("at the limit got %d checksums and %v", len(got), err)
	}
}
