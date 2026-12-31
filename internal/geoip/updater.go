package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/remotedata"
)

const (
	maxMindBaseURL  = "https://download.maxmind.com/geoip/databases"
	maxDownloadSize = 150 * 1024 * 1024 // 150MB
	// MaxDatabaseBytes bounds the .mmdb entry of an archive. Real GeoLite2
	// files are ~70MB; 500MiB is generous. The check sits on the tar header
	// and prevents a bomb-compressed entry from being written to disk.
	MaxDatabaseBytes = 500 * 1024 * 1024
	// maxArchiveSize bounds the unpacked archive. Skipping a member unpacks
	// it too, whatever the size of the .mmdb entry.
	maxArchiveSize  = MaxDatabaseBytes + 16*1024*1024
	downloadTimeout = 120 * time.Second
	stagingPrefix   = ".geoip-"
	// staleStagingAge is longer than any step of a running update.
	staleStagingAge = time.Hour
)

// EditionResult reports the outcome of updating a single GeoLite2 edition.
type EditionResult struct {
	Edition string // e.g. "GeoLite2-City"
	Status  string // "updated", "up_to_date", "error"
	Err     error  // nil unless Status == "error"
}

// errNoReader means nothing can parse a database outside this process.
var errNoReader = errors.New("no isolated parser for GeoIP databases")

// Update downloads GeoLite2 databases from MaxMind's direct download API and
// has reader unpack and check them.
// Returns one EditionResult per edition. Returns nil if credentials are empty.
func Update(ctx context.Context, reader Reader, dbDir, accountID, licenseKey string, editions []string) []EditionResult {
	if accountID == "" || licenseKey == "" {
		return nil
	}

	if err := os.MkdirAll(dbDir, 0700); err != nil {
		result := make([]EditionResult, len(editions))
		for i, ed := range editions {
			result[i] = EditionResult{Edition: ed, Status: "error", Err: fmt.Errorf("creating directory: %w", err)}
		}
		return result
	}

	client := &http.Client{Timeout: downloadTimeout}
	results := make([]EditionResult, len(editions))

	for i, edition := range editions {
		results[i] = updateEdition(ctx, reader, client, dbDir, accountID, licenseKey, edition, maxMindBaseURL)
	}
	return results
}

func updateEdition(ctx context.Context, reader Reader, client *http.Client, dbDir, accountID, licenseKey, edition, baseURL string) EditionResult {
	if reader == nil {
		return EditionResult{Edition: edition, Status: "error", Err: errNoReader}
	}
	url := fmt.Sprintf("%s/%s/download?suffix=tar.gz", baseURL, edition)
	markerPath := filepath.Join(dbDir, ".last-modified-"+edition)
	destPath := filepath.Join(dbDir, edition+".mmdb")

	// Read stored Last-Modified
	storedLM := ""
	// #nosec G304 -- filepath.Join under operator-configured dbDir.
	if data, err := os.ReadFile(markerPath); err == nil {
		storedLM = strings.TrimSpace(string(data))
	}

	// HEAD request to check Last-Modified
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return EditionResult{Edition: edition, Status: "error", Err: err}
	}
	headReq.SetBasicAuth(accountID, licenseKey)

	headResp, err := client.Do(headReq)
	if err != nil {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("HEAD request: %w", err)}
	}
	headResp.Body.Close()

	if headResp.StatusCode == 401 {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("invalid MaxMind credentials")}
	}
	if headResp.StatusCode == 429 {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("rate limited by MaxMind")}
	}
	if headResp.StatusCode != 200 {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("HEAD returned HTTP %d", headResp.StatusCode)}
	}

	remoteLM := headResp.Header.Get("Last-Modified")
	// The marker says what was downloaded, not that the file is still usable.
	if storedLM != "" && storedLM == remoteLM {
		err = verifyFile(ctx, reader, destPath)
		if err == nil {
			return EditionResult{Edition: edition, Status: "up_to_date"}
		}
		// Only a missing or damaged file is worth another download.
		if !errors.Is(err, ErrRefused) && !errors.Is(err, fs.ErrNotExist) {
			return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("check installed database: %w", err)}
		}
	}

	// GET request to download
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return EditionResult{Edition: edition, Status: "error", Err: err}
	}
	getReq.SetBasicAuth(accountID, licenseKey)
	remotedata.Plain(getReq)

	getResp, err := client.Do(getReq)
	if err != nil {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("download: %w", err)}
	}
	defer getResp.Body.Close()

	if getResp.StatusCode != 200 {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("download returned HTTP %d", getResp.StatusCode)}
	}

	// Reject oversized responses upfront if Content-Length is known
	if getResp.ContentLength > maxDownloadSize {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("download too large: %d bytes (max %d)", getResp.ContentLength, maxDownloadSize)}
	}

	removeStaleStaging(dbDir)
	// A CLI update and the daemon can run together. Neither may touch the
	// other's files.
	staging, err := os.MkdirTemp(dbDir, stagingPrefix+"*")
	if err != nil {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("stage: %w", err)}
	}
	defer func() { _ = os.RemoveAll(staging) }()
	mmdbTmpPath := filepath.Join(staging, "download.mmdb")
	if err := unpackDownload(ctx, reader, getResp.Body, staging, mmdbTmpPath, edition); err != nil {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("extract: %w", err)}
	}
	if err := verifyFile(ctx, reader, mmdbTmpPath); err != nil {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("validate: %w", err)}
	}

	// Atomic install
	if err := os.Rename(mmdbTmpPath, destPath); err != nil {
		return EditionResult{Edition: edition, Status: "error", Err: fmt.Errorf("install: %w", err)}
	}

	// Save Last-Modified marker
	if remoteLM != "" {
		_ = os.WriteFile(markerPath, []byte(remoteLM), 0600)
	}

	return EditionResult{Edition: edition, Status: "updated"}
}

// removeStaleStaging removes what killed updates left in dbDir.
func removeStaleStaging(dbDir string) {
	entries, _ := os.ReadDir(dbDir) // A folder that cannot be read fails the update next.
	for _, e := range entries {
		info, err := e.Info()
		if err == nil && strings.HasPrefix(e.Name(), stagingPrefix) && time.Since(info.ModTime()) > staleStagingAge {
			_ = os.RemoveAll(filepath.Join(dbDir, e.Name()))
		}
	}
}

// verifyFile has reader check the database at path.
func verifyFile(ctx context.Context, reader Reader, path string) error {
	db, err := openDatabase(path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return reader.Verify(ctx, db)
}

// unpackDownload saves the archive in body and leaves its database at dest,
// in a file only this process ever had open for writing.
func unpackDownload(ctx context.Context, reader Reader, body io.Reader, staging, dest, edition string) error {
	archivePath := filepath.Join(staging, "archive")
	if err := writeFile(archivePath, body, maxDownloadSize); err != nil {
		return fmt.Errorf("download: %w", err)
	}
	archive, err := os.Open(archivePath) // #nosec G304 -- in our own staging folder.
	if err != nil {
		return err
	}
	defer func() { _ = archive.Close() }()
	unpacked, err := os.OpenFile(filepath.Join(staging, "unpacked"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600) // #nosec G304 -- as above.
	if err != nil {
		return err
	}
	defer func() { _ = unpacked.Close() }()
	out, err := os.OpenFile(unpacked.Name(), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	err = reader.Unpack(ctx, archive, out, edition)
	_ = out.Close()
	if err != nil {
		return err
	}
	_, _ = archive.Close(), os.Remove(archivePath) // Free the space before the copy.
	// The worker may still hold the descriptor it wrote to. Check and install
	// a copy it never had.
	return writeFile(dest, io.NewSectionReader(unpacked, 0, MaxDatabaseBytes+1), MaxDatabaseBytes)
}

// writeFile creates path from at most limit bytes of r. An empty or larger
// content is an error.
func writeFile(path string, r io.Reader, limit int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- in our own staging folder.
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	switch {
	case err != nil:
	case n == 0:
		err = errors.New("no data")
	case n > limit:
		err = fmt.Errorf("too large: more than %d bytes", limit)
	default:
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
