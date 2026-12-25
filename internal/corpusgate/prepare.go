// Package corpusgate provisions pinned clean applications for detector tests.
package corpusgate

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Manifest struct {
	Version int      `json:"version"`
	Sources []Source `json:"sources"`
	// Pending lists supported CMSs with no pinned source yet. See Validate.
	Pending []PendingCMS `json:"pending,omitempty"`
}

type Source struct {
	ID string `json:"id"`
	// CMS names the supported kind this archive belongs to; a plugin or
	// theme names the CMS it runs on. Libraries leave it out.
	CMS         string `json:"cms,omitempty"`
	Version     string `json:"version"`
	URL         string `json:"url"`
	SHA256      string `json:"sha256"`
	License     string `json:"license"`
	LicenseFile string `json:"license_file"`
	Files       int    `json:"files"`
}

type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

const maxArchive = 512 << 20
const maxExpanded = 1 << 30

// Prepare refuses to reuse extracted trees: only authenticated archive caches
// survive runs, so removed vendor files cannot inflate the next inventory.
func Prepare(ctx context.Context, manifest Manifest, cache, destination string) ([]File, error) {
	// Validate before any directory, cache or network side effect so a
	// drifted manifest is refused without leaving artifacts behind.
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	return prepareSources(ctx, manifest.Sources, cache, archiveCacheDir, destination)
}

// PrepareLibraries does the same for a library manifest. Its cache namespace
// keeps pruning independent even when both modes use the same cache root.
func PrepareLibraries(ctx context.Context, manifest LibraryManifest, cache, destination string) ([]File, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	return prepareSources(ctx, manifest.Sources, cache, libraryCacheDir, destination)
}

func prepareSources(ctx context.Context, sources []Source, cache, namespace, destination string) ([]File, error) {
	if err := os.Mkdir(destination, 0700); err != nil {
		return nil, fmt.Errorf("new corpus directory: %w", err)
	}
	if err := os.MkdirAll(cache, 0700); err != nil {
		return nil, err
	}
	cacheRoot, err := os.OpenRoot(cache)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cacheRoot.Close() }()
	managed, lock, err := openArchiveCache(cacheRoot, namespace)
	if err != nil {
		return nil, err
	}
	defer func() { _ = managed.Close() }()
	defer func() { _ = lock.Close() }()
	pinned := make(map[string]bool, len(sources))
	for _, s := range sources {
		pinned[strings.ToLower(s.SHA256)+".zip"] = true
	}
	// Prune before downloads so failed runs cannot accumulate retired pins.
	if err := dropUnpinned(managed, pinned); err != nil {
		return nil, err
	}
	var inventory []File
	for _, s := range sources {
		f, n, err := cachedArchive(ctx, cacheRoot, managed, s)
		if err != nil {
			return nil, fmt.Errorf("archive %s: %w", s.ID, err)
		}
		rows, err := extract(f, n, destination, s)
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, fmt.Errorf("extract %s: %w", s.ID, err)
		}
		inventory = append(inventory, rows...)
	}
	sort.Slice(inventory, func(i, j int) bool { return inventory[i].Path < inventory[j].Path })
	return inventory, nil
}

func extract(archive io.ReaderAt, size int64, destination string, source Source) ([]File, error) {
	z, err := zip.NewReader(archive, size)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(destination, source.ID)
	if err = os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	var rows []File
	var expanded int64
	license := false
	for _, entry := range z.File {
		name := strings.TrimSuffix(entry.Name, "/")
		if !filepath.IsLocal(name) || strings.Contains(name, "\\") {
			return nil, fmt.Errorf("unsafe archive name %q", name)
		}
		if entry.FileInfo().IsDir() {
			if err := root.MkdirAll(name, 0700); err != nil {
				return nil, err
			}
			continue
		}
		if !entry.Mode().IsRegular() {
			return nil, fmt.Errorf("unsupported archive entry %q", name)
		}
		if len(rows) >= source.Files || entry.UncompressedSize64 > maxExpanded || expanded+int64(entry.UncompressedSize64) > maxExpanded {
			return nil, fmt.Errorf("corpus exceeds pinned inventory or size limit")
		}
		if err := root.MkdirAll(filepath.Dir(name), 0700); err != nil {
			return nil, err
		}
		out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		in, err := entry.Open()
		if err != nil {
			_ = out.Close()
			return nil, err
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, maxExpanded-expanded+1))
		readClose, writeClose := in.Close(), out.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if readClose != nil {
			return nil, readClose
		}
		if writeClose != nil {
			return nil, writeClose
		}
		expanded += n
		if expanded > maxExpanded || n != int64(entry.UncompressedSize64) {
			return nil, fmt.Errorf("invalid expanded size")
		}
		if name == source.LicenseFile && n > 0 {
			license = true
		}
		rows = append(rows, File{Path: filepath.ToSlash(filepath.Join(source.ID, name)), SHA256: hex.EncodeToString(h.Sum(nil)), Bytes: n})
	}
	if len(rows) != source.Files || !license {
		return nil, fmt.Errorf("incomplete corpus: files=%d want=%d license=%t", len(rows), source.Files, license)
	}
	return rows, nil
}

func WriteJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	// #nosec G703 -- The local command or test runner selects this artifact path; vendor content never supplies it.
	return os.WriteFile(path, append(data, '\n'), 0600)
}
