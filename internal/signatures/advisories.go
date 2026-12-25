package signatures

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/atomicio"
)

var advisoryAtomicWrite = atomicio.AtomicWrite
var advisoryInstallMu sync.Mutex

// A missing or malformed file can be repaired. An I/O error leaves the
// installed build time unknown, so it must block replacement.
func installedAdvisories(state string) (advisory.Header, error) {
	h, err := advisory.Load(state, func(advisory.Record) {})
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && !errors.Is(err, os.ErrNotExist) {
		return h, err
	}
	return h, nil
}

func advisoryDownload(ctx context.Context, address string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: forgeHTTPTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mirror returned HTTP %d", resp.StatusCode)
	}
	return readForgeReply(resp.Body, limit)
}

// AdvisoryOptions configures one advisory feed update.
type AdvisoryOptions struct {
	StatePath  string
	URL        string // mirror URL with a {version} directory
	SigningKey string // hex ed25519 public key
	// Read turns the verified download into the installed form. The daemon
	// passes its parse worker, so the feed is never parsed in a root process.
	Read func(context.Context, *os.File) ([]byte, advisory.Header, error)
}

// AdvisoryUpdate installs the mirror's newest advisory feed when it is newer
// than the installed one. Any failure leaves the installed feed as it was. It
// returns the header of the feed now installed.
func AdvisoryUpdate(ctx context.Context, opts AdvisoryOptions) (advisory.Header, bool, error) {
	if opts.Read == nil {
		return advisory.Header{}, false, errors.New("advisory update: no reader for the downloaded feed")
	}
	if opts.SigningKey == "" {
		return advisory.Header{}, false, errors.New("advisories.signing_key is required")
	}
	installed, err := installedAdvisories(opts.StatePath)
	if err != nil {
		return installed, false, err
	}
	pointer, ok := forgeLatestPointerURL(opts.URL, "")
	if !ok {
		return installed, false, errForgePointerAbsent
	}
	raw, err := advisoryDownload(ctx, pointer, 128)
	if err != nil {
		return installed, false, fmt.Errorf("checking the advisory mirror: %w", err)
	}
	tag := strings.TrimSpace(string(raw))
	if !forgeValidTag(tag) {
		return installed, false, errors.New("invalid advisory version")
	}
	if !installed.Generated.IsZero() && tag == AdvisoryVersion(installed.Generated) {
		return installed, false, nil
	}
	feedURL := forgeDownloadURL(opts.URL, "", tag)
	data, err := advisoryDownload(ctx, feedURL, forgeMaxZIPSize)
	if err != nil {
		return installed, false, fmt.Errorf("downloading advisories: %w", err)
	}
	sig, err := advisoryDownload(ctx, feedURL+".sig", 1024)
	if err != nil {
		return installed, false, err
	}
	if err = VerifySignature(opts.SigningKey, data, sig); err != nil {
		return installed, false, fmt.Errorf("advisory feed signature invalid: %w", err)
	}

	dir := filepath.Dir(advisory.Path(opts.StatePath))
	if err = os.MkdirAll(dir, 0700); err != nil {
		return installed, false, err
	}
	body, _, err := readAdvisoryDownload(ctx, dir, data, opts.Read)
	if err != nil {
		return installed, false, err
	}
	head, err := advisory.VerifiedHeader(data, body)
	if err != nil {
		return installed, false, err
	}
	// A second update may have finished while this download was in flight.
	advisoryInstallMu.Lock()
	defer advisoryInstallMu.Unlock()
	current, err := installedAdvisories(opts.StatePath)
	if err != nil {
		return installed, false, err
	}
	if current.Generated.After(installed.Generated) {
		installed = current
	}
	if err = ctx.Err(); err != nil {
		return installed, false, err
	}
	// The pointer is not signed. The build time inside the feed is.
	if head.Generated.Before(installed.Generated) {
		return installed, false, fmt.Errorf("%w: advisory feed was built %s, the installed one %s", ErrUpdateRollback,
			head.Generated.Format(time.RFC3339), installed.Generated.Format(time.RFC3339))
	}
	if head.Generated.Equal(installed.Generated) {
		return installed, false, nil
	}
	if err = installAdvisories(advisory.Path(opts.StatePath), body); err != nil {
		return installed, false, fmt.Errorf("installing advisories: %w", err)
	}
	return head, true, nil
}

// AtomicWrite may fail syncing the directory after rename. Keep a link to
// the previous inode so recovery needs no space for another copy of the feed.
// The install lock covers both rename and recovery.
func installAdvisories(path string, body []byte) error {
	dir, err := os.MkdirTemp(filepath.Dir(path), ".previous.*")
	if err != nil {
		return err
	}
	previous := filepath.Join(dir, "feed.bin")
	defer func() { _ = os.Remove(dir) }()
	err = os.Link(path, previous)
	hadFeed := err == nil
	if !hadFeed && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	writeErr := advisoryAtomicWrite(path, 0600, body)
	if writeErr == nil {
		if hadFeed {
			_ = os.Remove(previous)
		}
		return nil
	}
	if hadFeed {
		// If rename never happened both names still refer to the same file.
		err = os.Rename(previous, path)
		if err == nil {
			_ = os.Remove(previous)
		}
	} else {
		err = os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	if err != nil {
		return errors.Join(writeErr, fmt.Errorf("restoring previous advisories: %w", err))
	}
	return writeErr
}

// AdvisoryVersion is the mirror directory name of a feed built at t.
func AdvisoryVersion(t time.Time) string { return t.UTC().Format("20060102T150405Z") }

// readAdvisoryDownload hands data to read as an unlinked file.
func readAdvisoryDownload(ctx context.Context, dir string, data []byte, read func(context.Context, *os.File) ([]byte, advisory.Header, error)) ([]byte, advisory.Header, error) {
	f, err := os.CreateTemp(dir, ".download.*.tmp")
	if err != nil {
		return nil, advisory.Header{}, err
	}
	defer func() { _ = f.Close() }()
	if err = os.Remove(f.Name()); err != nil {
		return nil, advisory.Header{}, err
	}
	if _, err = f.Write(data); err != nil {
		return nil, advisory.Header{}, err
	}
	if _, err = f.Seek(0, 0); err != nil {
		return nil, advisory.Header{}, err
	}
	return read(ctx, f)
}
