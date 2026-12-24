package corpusgate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func FuzzCorpusArchive(f *testing.F) {
	seed := func(names ...string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, name := range names {
			w, err := zw.Create(name)
			if err == nil && name[len(name)-1] != '/' {
				_, err = w.Write([]byte("<?php // " + name))
			}
			if err != nil {
				f.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			f.Fatal(err)
		}
		return buf.Bytes()
	}
	valid := seed("LICENSE", "lib/", "lib/a.php")
	f.Add(valid, 2)
	f.Add(valid, 1)
	f.Add(valid, 3)
	f.Add(valid[:len(valid)-30], 2)
	f.Add(seed("LICENSE", "lib/../a.php"), 2)
	f.Add(seed("LICENSE", "../a.php"), 2)
	f.Add(seed("LICENSE", "LICENSE"), 2)
	f.Add([]byte{}, 0)
	f.Fuzz(func(t *testing.T, archive []byte, files int) {
		base := t.TempDir()
		destination := filepath.Join(base, "out")
		if err := os.Mkdir(destination, 0o700); err != nil {
			t.Fatal(err)
		}
		rows, err := extract(bytes.NewReader(archive), int64(len(archive)), destination, Source{ID: "kit", LicenseFile: "LICENSE", Files: files})
		for _, dir := range []string{base, destination} {
			entries, readErr := os.ReadDir(dir)
			if readErr != nil || len(entries) > 1 {
				t.Fatalf("%d entries in %s, error %v", len(entries), dir, readErr)
			}
		}
		if err != nil {
			if rows != nil {
				t.Fatalf("%d rows with error %v", len(rows), err)
			}
			return
		}
		if len(rows) != files {
			t.Fatalf("%d rows, want %d", len(rows), files)
		}
		seen := map[string]bool{}
		for _, row := range rows {
			data, readErr := os.ReadFile(filepath.Join(destination, row.Path))
			sum := sha256.Sum256(data)
			if readErr != nil || int64(len(data)) != row.Bytes || hex.EncodeToString(sum[:]) != row.SHA256 || seen[row.Path] {
				t.Fatalf("row %+v does not match the file on disk, error %v", row, readErr)
			}
			seen[row.Path] = true
		}
	})
}
