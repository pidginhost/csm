package signatures

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/atomicio"
)

var advisoryAtomicWrite = atomicio.AtomicWrite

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
	// A missing or damaged feed leaves installed empty, so any signed feed
	// replaces it.
	installed, _ := advisory.Load(opts.StatePath, func(advisory.Record) {})

	tag, err := forgeLatestTagFromMirror(opts.URL, "")
	if err != nil {
		return installed, false, fmt.Errorf("checking the advisory mirror: %w", err)
	}
	if !installed.Generated.IsZero() && tag == AdvisoryVersion(installed.Generated) {
		return installed, false, nil
	}
	feedURL := forgeDownloadURL(opts.URL, "", tag)
	data, err := forgeDownload(feedURL)
	if err != nil {
		return installed, false, fmt.Errorf("downloading advisories: %w", err)
	}
	sig, err := fetchSignature(feedURL + ".sig")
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
	body, head, err := readAdvisoryDownload(ctx, dir, data, opts.Read)
	if err != nil {
		return installed, false, err
	}
	// The pointer is not signed; the build time inside the feed is.
	if head.Generated.Before(installed.Generated) {
		return installed, false, fmt.Errorf("%w: advisory feed was built %s, the installed one %s", ErrUpdateRollback,
			head.Generated.Format(time.RFC3339), installed.Generated.Format(time.RFC3339))
	}
	if head.Generated.Equal(installed.Generated) {
		return installed, false, nil
	}
	if err = advisoryAtomicWrite(advisory.Path(opts.StatePath), 0600, body); err != nil {
		return installed, false, fmt.Errorf("installing advisories: %w", err)
	}
	return head, true, nil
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
