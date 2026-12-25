package advisory

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// magic starts the installed form: length-prefixed fields, so that root reads
// no JSON or compressed data that came from the network.
const magic = "CSM advisories 2\n"

// Header describes an installed feed.
type Header struct {
	Generated time.Time
	Sources   []Source
	Counts    map[string]int // records per ecosystem
}

// WriteInstalled writes f in the installed form.
func WriteInstalled(w io.Writer, f Feed) error {
	sum, err := installedDigest(f)
	if err != nil {
		return err
	}
	if _, err = io.WriteString(w, magic); err != nil {
		return err
	}
	if _, err = w.Write(sum); err != nil {
		return err
	}
	return writeRecords(w, f)
}

// The signed download and the installed file carry the same digest. Hash in
// a separate pass so the worker never buffers a second copy of the records.
func installedDigest(f Feed) ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	h := sha256.New()
	if err := writeRecords(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func writeRecords(w io.Writer, f Feed) error {
	e := encoder{w: bufio.NewWriter(w)}
	e.num(uint64(f.Generated.Unix())) // #nosec G115 -- validate requires a positive time.
	e.num(uint64(len(f.Sources)))
	for _, s := range f.Sources {
		e.text(s.Name, s.License, s.URL, s.Notice)
	}
	e.num(uint64(len(f.Records)))
	for _, r := range f.Records {
		e.text(r.Ecosystem, r.Package, r.ID, r.CVE, r.Severity, r.Title, r.URL)
		e.num(uint64(len(r.Ranges)))
		for _, v := range r.Ranges {
			var flags uint64
			if v.FromExclusive {
				flags |= 1
			}
			if v.ToInclusive {
				flags |= 2
			}
			e.num(flags)
			e.text(v.From, v.To)
		}
	}
	return e.w.Flush() // bufio keeps the first write error.
}

type encoder struct {
	w   *bufio.Writer
	buf [binary.MaxVarintLen64]byte
}

func (e *encoder) num(n uint64) { _, _ = e.w.Write(e.buf[:binary.PutUvarint(e.buf[:], n)]) }

func (e *encoder) text(fields ...string) {
	for _, s := range fields {
		e.num(uint64(len(s)))
		_, _ = e.w.WriteString(s)
	}
}

// ReadInstalled reads the installed form and calls visit with each record,
// checked again. An error means the data is damaged, and records already
// visited must be discarded.
func ReadInstalled(r io.Reader, visit func(Record)) (Header, error) {
	var prefix [len(magic) + sha256.Size]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return Header{}, fmt.Errorf("read advisory header: %w", err)
	}
	if string(prefix[:len(magic)]) != magic {
		return Header{}, errors.New("not an installed advisory feed")
	}
	hsh := sha256.New()
	body := &io.LimitedReader{R: r, N: MaxInstalledBytes + 1 - int64(len(prefix))}
	d := decoder{r: bufio.NewReader(io.TeeReader(body, hsh))}
	h := Header{Generated: time.Unix(int64(d.num(1<<40)), 0).UTC(), Counts: map[string]int{}} // #nosec G115 -- bounded by num.
	// A one-record feed carries the header checks: time, sources and count.
	for range d.num(maxSources) {
		h.Sources = append(h.Sources, Source{Name: d.text(), License: d.text(), URL: d.text(), Notice: d.text()})
	}
	n := d.num(maxRecords)
	for i := range n {
		rec := Record{Ecosystem: d.text(), Package: d.text(), ID: d.text(), CVE: d.text(), Severity: d.text(), Title: d.text(), URL: d.text()}
		for range d.num(maxRanges) {
			flags := d.num(3)
			rec.Ranges = append(rec.Ranges, Range{FromExclusive: flags&1 != 0, ToInclusive: flags&2 != 0, From: d.text(), To: d.text()})
		}
		if d.err != nil {
			break
		}
		if i == 0 {
			if err := (Feed{Generated: h.Generated, Sources: h.Sources, Records: []Record{rec}}).validate(); err != nil {
				return Header{}, err
			}
		} else if err := rec.Validate(); err != nil {
			return Header{}, fmt.Errorf("advisory %d: %w", i, err)
		}
		h.Counts[rec.Ecosystem]++
		visit(rec)
	}
	if d.err != nil {
		return Header{}, fmt.Errorf("advisory feed is damaged: %w", d.err)
	}
	if n == 0 {
		return Header{}, errors.New("advisory feed holds no advisories")
	}
	if _, err := d.r.ReadByte(); err == nil {
		return Header{}, errors.New("advisory feed has trailing data")
	} else if !errors.Is(err, io.EOF) {
		return Header{}, err
	}
	if body.N == 0 {
		return Header{}, errTooLarge
	}
	if string(hsh.Sum(nil)) != string(prefix[len(magic):]) {
		return Header{}, errors.New("advisory feed checksum mismatch")
	}
	return h, nil
}

// decoder keeps its first error; after it every value reads as empty.
type decoder struct {
	r   *bufio.Reader
	err error
}

func (d *decoder) num(limit uint64) uint64 {
	if d.err != nil {
		return 0
	}
	n, err := binary.ReadUvarint(d.r)
	if err == nil && n > limit {
		err = fmt.Errorf("value %d is above %d", n, limit)
	}
	if err != nil {
		d.err = err
		return 0
	}
	return n
}

func (d *decoder) text() string {
	n := d.num(maxText)
	if d.err != nil || n == 0 {
		return ""
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(d.r, buf); err != nil {
		d.err = err
		return ""
	}
	return string(buf)
}

// Load reads the feed installed under statePath. The error matches
// os.ErrNotExist when none is installed.
func Load(statePath string, visit func(Record)) (Header, error) {
	f, err := os.Open(Path(statePath)) // #nosec G304 -- fixed name under the state directory.
	if err != nil {
		return Header{}, err
	}
	defer func() { _ = f.Close() }()
	return ReadInstalled(f, visit)
}
