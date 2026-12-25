package advisory

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// feedFormat changes when an older CSM could misread the signed feed.
const feedFormat = 2

type wireFeed struct {
	Format    int       `json:"format"`
	Generated time.Time `json:"generated"`
	Sources   []Source  `json:"sources"`
	Records   []Record  `json:"advisories"`
}

// WriteFeed writes the form the mirror signs and publishes: gzipped JSON.
func WriteFeed(w io.Writer, f Feed) error {
	sum, err := installedDigest(f)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(w)
	zw.Extra = append([]byte(digestField), sum...)
	if err := json.NewEncoder(zw).Encode(wireFeed{Format: feedFormat, Generated: f.Generated, Sources: f.Sources, Records: f.Records}); err != nil {
		return err
	}
	return zw.Close()
}

// RFC 1952 extra subfield CS holds the SHA-256 digest of the installed
// records. The daemon checks this fixed prefix after signature verification
// without running a decompressor or a JSON decoder as root.
const digestField = "CS\x20\x00"

// VerifiedHeader checks the installed bytes against a signature-verified
// download and derives the rollback time from those same bytes.
func VerifiedHeader(download, installed []byte) (Header, error) {
	const start = 12 + len(digestField) // gzip header and XLEN
	if len(download) < start+sha256.Size || !bytes.HasPrefix(download, []byte("\x1f\x8b\x08\x04")) ||
		string(download[10:start]) != "\x24\x00"+digestField || len(installed) < len(magic)+sha256.Size ||
		!bytes.Equal(installed[len(magic):len(magic)+sha256.Size], download[start:start+sha256.Size]) {
		return Header{}, errors.New("worker reply does not match signed advisories")
	}
	return ReadInstalled(bytes.NewReader(installed), func(Record) {})
}

// ParseFeed reads a published feed and refuses it whole if any part is
// malformed. The daemon only calls it inside a parse worker.
func ParseFeed(r io.Reader) (Feed, error) {
	br := bufio.NewReader(r)
	zr, err := gzip.NewReader(br)
	if err != nil {
		return Feed{}, fmt.Errorf("feed is not gzip: %w", err)
	}
	zr.Multistream(false)
	body := &boundedReader{r: zr, left: maxFeedBytes}
	dec := json.NewDecoder(body)
	var wire wireFeed
	if err = dec.Decode(&wire); err != nil {
		return Feed{}, fmt.Errorf("feed JSON: %w", err)
	}
	if wire.Format != feedFormat {
		return Feed{}, fmt.Errorf("feed format %d is not supported", wire.Format)
	}
	// Reading to the end also checks the gzip checksum.
	if err = dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return Feed{}, errors.New("feed has trailing data")
	}
	if _, err = br.ReadByte(); !errors.Is(err, io.EOF) {
		return Feed{}, errors.New("feed has trailing data")
	}
	f := Feed{Generated: wire.Generated.UTC().Truncate(time.Second), Sources: wire.Sources, Records: wire.Records}
	sum, err := installedDigest(f)
	if err != nil {
		return Feed{}, err
	}
	if !bytes.Equal(zr.Extra, append([]byte(digestField), sum...)) {
		return Feed{}, errors.New("advisory digest mismatch")
	}
	return f, nil
}

// boundedReader fails instead of ending early, so a cut feed is never whole.
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}
