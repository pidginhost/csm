package advisory

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// feedFormat changes when an older CSM could misread the signed feed.
const feedFormat = 1

type wireFeed struct {
	Format    int       `json:"format"`
	Generated time.Time `json:"generated"`
	Sources   []Source  `json:"sources"`
	Records   []Record  `json:"advisories"`
}

// WriteFeed writes the form the mirror signs and publishes: gzipped JSON.
func WriteFeed(w io.Writer, f Feed) error {
	if err := f.validate(); err != nil {
		return err
	}
	zw := gzip.NewWriter(w)
	if err := json.NewEncoder(zw).Encode(wireFeed{Format: feedFormat, Generated: f.Generated, Sources: f.Sources, Records: f.Records}); err != nil {
		return err
	}
	return zw.Close()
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
	if err := dec.Decode(&wire); err != nil {
		return Feed{}, fmt.Errorf("feed JSON: %w", err)
	}
	if wire.Format != feedFormat {
		return Feed{}, fmt.Errorf("feed format %d is not supported", wire.Format)
	}
	// Reading to the end also checks the gzip checksum.
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return Feed{}, errors.New("feed has trailing data")
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		return Feed{}, errors.New("feed has trailing data")
	}
	f := Feed{Generated: wire.Generated.UTC().Truncate(time.Second), Sources: wire.Sources, Records: wire.Records}
	return f, f.validate()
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
