package wpcheck

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
