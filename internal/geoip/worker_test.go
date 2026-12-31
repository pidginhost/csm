package geoip

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Files on disk around the worker's side, for tests of the parsers alone.
func extractMMDB(r io.Reader, destPath, edition string) error {
	f := &lateFile{path: destPath}
	return errors.Join(ExtractMMDB(r, f, edition), f.close())
}

// lateFile is created by its first write, or by closing after success.
type lateFile struct {
	path string
	f    *os.File
}

func (l *lateFile) Write(p []byte) (n int, err error) {
	if l.f == nil {
		if l.f, err = os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err != nil {
			return 0, err
		}
	}
	return l.f.Write(p)
}

func (l *lateFile) close() error {
	if l.f == nil {
		return nil
	}
	return l.f.Close()
}

func validateMMDB(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return VerifyMMDB(data)
}

func updateEditionWithURL(client *http.Client, dbDir, accountID, licenseKey, edition, baseURL string) EditionResult {
	return updateEdition(context.Background(), InProcess{}, client, dbDir, accountID, licenseKey, edition, baseURL)
}

// fakeReader fails or misbehaves where the test says so.
type fakeReader struct {
	InProcess
	unpack func(archive, out *os.File, edition string) error
	verify func(db *os.File) error
}

func (r fakeReader) Unpack(ctx context.Context, archive, out *os.File, edition string) error {
	if r.unpack != nil {
		return r.unpack(archive, out, edition)
	}
	return r.InProcess.Unpack(ctx, archive, out, edition)
}

func (r fakeReader) Verify(ctx context.Context, db *os.File) error {
	if r.verify != nil {
		return r.verify(db)
	}
	return r.InProcess.Verify(ctx, db)
}

func archiveServer(t *testing.T, archive []byte) (url string, gets *int) {
	t.Helper()
	gets = new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", "Tue, 30 Mar 2026 00:00:00 GMT")
		if r.Method == http.MethodGet {
			if got := r.Header.Get("Accept-Encoding"); got != "identity" {
				t.Errorf("asked for encoding %q, which net/http unpacks in this process", got)
			}
			*gets++
			_, _ = w.Write(archive)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, gets
}

func onlyInstalled(t *testing.T, dir string, want []byte) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".geoip-") {
			t.Errorf("%s was left behind", e.Name())
		}
	}
	if got, err := os.ReadFile(filepath.Join(dir, "GeoLite2-City.mmdb")); err != nil || !bytes.Equal(got, want) {
		t.Errorf("installed %d bytes, %v; want the %d bytes from before", len(got), err, len(want))
	}
}

// A worker that keeps its descriptor must not be able to change the file
// after it was checked, or while it is in use.
func TestUpdateInstallsAFileTheWorkerCannotWrite(t *testing.T) {
	url, _ := archiveServer(t, buildFakeTarGz("GeoLite2-City"))
	dir := t.TempDir()
	var kept *os.File
	reader := fakeReader{unpack: func(archive, out *os.File, edition string) error {
		var err error
		if kept, err = os.OpenFile(out.Name(), os.O_WRONLY, 0); err != nil {
			return err
		}
		return InProcess{}.Unpack(context.Background(), archive, out, edition)
	}}
	reader.verify = func(db *os.File) error {
		if _, err := db.Write([]byte("x")); err == nil {
			t.Error("the checking worker can write the database")
		}
		return InProcess{}.Verify(context.Background(), db)
	}
	res := updateEdition(context.Background(), reader, http.DefaultClient, dir, "a", "k", "GeoLite2-City", url)
	if res.Status != "updated" {
		t.Fatalf("%+v", res)
	}
	defer func() { _ = kept.Close() }()
	if _, err := kept.WriteAt([]byte("changed"), 0); err != nil {
		t.Fatal(err)
	}
	onlyInstalled(t, dir, minimalMMDB)
}

func TestUpdateFailureKeepsTheDatabase(t *testing.T) {
	refused := fmt.Errorf("%w: damaged", ErrRefused)
	died := errors.New("worker died")
	for name, tc := range map[string]struct {
		reader Reader
		gets   int
		want   string
	}{
		"no worker":       {nil, 0, "no isolated"},
		"check dies":      {fakeReader{verify: func(*os.File) error { return died }}, 0, "worker died"},
		"unpack refused":  {fakeReader{verify: func(*os.File) error { return refused }, unpack: func(_, _ *os.File, _ string) error { return refused }}, 1, "extract"},
		"unpack dies":     {fakeReader{verify: func(*os.File) error { return refused }, unpack: func(_, _ *os.File, _ string) error { return died }}, 1, "extract"},
		"damaged content": {fakeReader{verify: func(*os.File) error { return refused }}, 1, "validate"},
		"nothing unpacked": {fakeReader{verify: func(*os.File) error { return refused }, unpack: func(_, _ *os.File, _ string) error { return nil }},
			1, "extract"},
		"larger than the limit": {fakeReader{verify: func(*os.File) error { return refused }, unpack: func(_, out *os.File, _ string) error {
			return out.Truncate(MaxDatabaseBytes + 1)
		}}, 1, "extract"},
	} {
		t.Run(name, func(t *testing.T) {
			url, gets := archiveServer(t, buildFakeTarGz("GeoLite2-City"))
			dir := t.TempDir()
			writeTestMMDB(t, filepath.Join(dir, "GeoLite2-City.mmdb"))
			if err := os.WriteFile(filepath.Join(dir, ".last-modified-GeoLite2-City"), []byte("Tue, 30 Mar 2026 00:00:00 GMT"), 0o600); err != nil {
				t.Fatal(err)
			}
			res := updateEdition(context.Background(), tc.reader, http.DefaultClient, dir, "a", "k", "GeoLite2-City", url)
			if res.Status != "error" || res.Err == nil || !strings.Contains(res.Err.Error(), tc.want) {
				t.Errorf("%+v, want an error naming %q", res, tc.want)
			}
			if *gets != tc.gets {
				t.Errorf("%d downloads, want %d", *gets, tc.gets)
			}
			onlyInstalled(t, dir, minimalMMDB)
		})
	}
}

// A killed update leaves up to a gigabyte behind. The next one removes that,
// but not the files of an update that runs beside it.
func TestUpdateRemovesWhatAKilledOneLeft(t *testing.T) {
	url, _ := archiveServer(t, buildFakeTarGz("GeoLite2-City"))
	dir := t.TempDir()
	stale, active := filepath.Join(dir, ".geoip-1"), filepath.Join(dir, ".geoip-2")
	old := time.Now().Add(-2 * time.Hour)
	if err := errors.Join(os.Mkdir(stale, 0o700), os.WriteFile(filepath.Join(stale, "unpacked"), []byte("x"), 0o600),
		os.Chtimes(stale, old, old), os.Mkdir(active, 0o700)); err != nil {
		t.Fatal(err)
	}
	res := updateEditionWithURL(http.DefaultClient, dir, "a", "k", "GeoLite2-City", url)
	if res.Status != "updated" {
		t.Fatalf("%+v", res)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old folder is still there: %v", err)
	}
	if _, err := os.Stat(active); err != nil {
		t.Errorf("the folder of a running update: %v", err)
	}
}

// A download that never ends is refused before anything reads it.
func TestUpdateRefusesALargeDownload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			return
		}
		w.(http.Flusher).Flush() // no Content-Length
		block := make([]byte, 1<<20)
		for range maxDownloadSize>>20 + 1 {
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	reader := fakeReader{unpack: func(_, _ *os.File, _ string) error {
		t.Error("a download past the limit reached the worker")
		return nil
	}}
	res := updateEdition(context.Background(), reader, http.DefaultClient, t.TempDir(), "a", "k", "GeoLite2-City", srv.URL)
	if res.Err == nil || !strings.Contains(res.Err.Error(), "too large") {
		t.Errorf("%+v", res)
	}
}
