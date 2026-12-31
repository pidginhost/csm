package geoip

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpdateCancellationKeepsInstalledDatabase(t *testing.T) {
	const edition = "GeoLite2-City"
	for _, step := range []string{"before update", "unpack", "verify"} {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			before := []byte("previous database")
			if err := os.WriteFile(filepath.Join(dir, edition+".mmdb"), before, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if step == "before update" {
				cancel()
			}
			client := &http.Client{Transport: rdapTransportFunc(func(req *http.Request) (*http.Response, error) {
				if ctx.Err() != nil {
					t.Error("request after cancellation")
				}
				resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
				resp.Header.Set("Last-Modified", "Tue, 30 Mar 2026 00:00:00 GMT")
				if req.Method == http.MethodGet {
					resp.Body = io.NopCloser(strings.NewReader("archive"))
				}
				return resp, nil
			})}
			reader := fakeReader{
				unpack: func(_, out *os.File, _ string) error {
					_, err := out.Write(minimalMMDB)
					if step == "unpack" {
						cancel()
					}
					return err
				},
				verify: func(*os.File) error {
					if step != "verify" {
						t.Error("verified after cancellation")
					}
					cancel()
					return nil
				},
			}
			res := updateEdition(ctx, reader, client, dir, "", "", edition, "https://example.com")
			if res.Status != "error" || !errors.Is(res.Err, context.Canceled) {
				t.Errorf("update result = %+v, want cancellation", res)
			}
			onlyInstalled(t, dir, before)
			if _, err := os.Stat(filepath.Join(dir, ".last-modified-"+edition)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("unexpected update marker: %v", err)
			}
		})
	}
}

func TestUpdateChecksAnUnchangedDatabaseOffline(t *testing.T) {
	const edition = "GeoLite2-City"
	const modified = "Tue, 30 Mar 2026 00:00:00 GMT"
	for _, tc := range []struct {
		name      string
		reader    Reader
		installed bool
		status    string
		gets      int
	}{
		{"missing worker", fakeReader{verify: func(*os.File) error { return os.ErrNotExist }}, true, "error", 0},
		{"healthy", InProcess{}, true, "up_to_date", 0},
		{"missing database", InProcess{}, false, "updated", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.installed {
				writeTestMMDB(t, filepath.Join(dir, edition+".mmdb"))
			}
			stale := filepath.Join(dir, ".geoip-123")
			old := time.Now().Add(-2 * staleStagingAge)
			if err := errors.Join(os.WriteFile(filepath.Join(dir, ".last-modified-"+edition), []byte(modified), 0o600),
				os.Mkdir(stale, 0o700), os.WriteFile(filepath.Join(stale, "archive"), []byte("old"), 0o600),
				os.Chtimes(stale, old, old)); err != nil {
				t.Fatal(err)
			}
			gets := 0
			client := &http.Client{Transport: rdapTransportFunc(func(req *http.Request) (*http.Response, error) {
				resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
				resp.Header.Set("Last-Modified", modified)
				if req.Method == http.MethodGet {
					gets++
					resp.Body = io.NopCloser(bytes.NewReader(buildFakeTarGz(edition)))
				}
				return resp, nil
			})}
			res := updateEdition(t.Context(), tc.reader, client, dir, "", "", edition, "https://example.com")
			if res.Status != tc.status || gets != tc.gets {
				t.Errorf("update = %+v after %d downloads, want %s and %d", res, gets, tc.status, tc.gets)
			}
			onlyInstalled(t, dir, minimalMMDB)
		})
	}
}

func TestStaleUpdateCleanupPreservesUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-2 * staleStagingAge)
	var keep []string
	for name, file := range map[string]string{
		".geoip-backup": "unpacked",
		".geoip-345":    "notes",
		".geoip-456":    "archive",
		".geoip-567":    "unpacked",
	} {
		path := filepath.Join(dir, name)
		child := filepath.Join(path, file)
		if err := errors.Join(os.Mkdir(path, 0o700), os.WriteFile(child, []byte("data"), 0o600)); err != nil {
			t.Fatal(err)
		}
		if name != ".geoip-456" {
			if err := os.Chtimes(path, old, old); err != nil {
				t.Fatal(err)
			}
		}
		if name != ".geoip-567" {
			keep = append(keep, child)
		}
	}
	regular := filepath.Join(dir, ".geoip-678")
	if err := errors.Join(os.WriteFile(regular, []byte("data"), 0o600), os.Chtimes(regular, old, old)); err != nil {
		t.Fatal(err)
	}
	removeStaleStaging(dir)
	for _, path := range append(keep, regular) {
		if got, err := os.ReadFile(path); err != nil || string(got) != "data" {
			t.Errorf("unrelated or active file changed: %s: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".geoip-567")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale upload left behind: %v", err)
	}
}

func TestUnpackFailureDoesNotStartCopy(t *testing.T) {
	for name, finish := range map[string]func(*os.File) error{
		"closed output":    func(f *os.File) error { return f.Close() },
		"oversized output": func(f *os.File) error { return f.Truncate(MaxDatabaseBytes + 1) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "download.mmdb")
			var source, target *os.File
			r := fakeReader{unpack: func(archive, out *os.File, _ string) error {
				source, target = archive, out
				if _, err := out.Write([]byte("data")); err != nil {
					return err
				}
				return finish(out)
			}}
			err := unpackDownload(t.Context(), r, strings.NewReader("archive"), dir, dest, "GeoLite2-City")
			if err == nil {
				t.Error("unusable output accepted")
			}
			if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("copied failed output: %v", err)
			}
			for _, f := range []*os.File{source, target} {
				if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Errorf("descriptor not released: %v", err)
				}
			}
		})
	}
}
