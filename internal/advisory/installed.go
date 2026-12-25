package advisory

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// magic starts the installed form: length-prefixed fields, so that root reads
// no JSON or compressed data that came from the network.
const magic = "CSM advisories 1\n"

// Header describes an installed feed.
type Header struct {
	Generated time.Time
	Sources   []Source
	Counts    map[string]int // records per ecosystem
}

// WriteInstalled writes f in the installed form.
func WriteInstalled(w io.Writer, f Feed) error {
	if err := f.validate(); err != nil {
		return err
	}
	e := encoder{w: bufio.NewWriter(w)}
	_, _ = e.w.WriteString(magic)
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
	d := decoder{r: bufio.NewReader(r)}
	head := make([]byte, len(magic))
	if _, err := io.ReadFull(d.r, head); err != nil || string(head) != magic {
		return Header{}, errors.New("not an installed advisory feed")
	}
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
	if _, err := d.r.ReadByte(); !errors.Is(err, io.EOF) {
		return Header{}, errors.New("advisory feed has trailing data")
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
	return ReadInstalled(io.LimitReader(f, MaxInstalledBytes), visit)
}
