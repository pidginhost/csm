// Package phar splits a PHP archive (PHAR) into the files it holds, so a
// content rule judges each of them alone, as it would on disk.
package phar

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"crypto/md5"  // #nosec G501 -- PHP format checksum, never authentication.
	"crypto/sha1" // #nosec G505 -- PHP 7 writes SHA-1 by default.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/cmsconfig"
	"github.com/pidginhost/csm/internal/contenttype"
)

// Limits on one archive. What lies past them is not split off.
const (
	// MaxMembers bounds the files one archive may list. Large tools bundle
	// several thousand.
	MaxMembers = 20_000
	// MaxUnpacked bounds the bytes all compressed members unpack to.
	MaxUnpacked = 40 << 20
	// maxRatio is how far beyond its own size an archive may unpack, on top
	// of the bytes the caller spares. Packed source stays below it. A tiny
	// archive of blanks would otherwise cost a scan of many megabytes.
	maxRatio = 10
	// maxStub bounds the source that is copied and read as PHP.
	maxStub = 1 << 20
	// maxLabel bounds the part of a member's name that a label quotes.
	maxLabel = 200
)

// SplitTimeout bounds one Split. A caller that waits for it in another process
// has to allow clearly more, or it never gets the parts of a slow archive. Only
// tests in slowed-down builds change it.
var SplitTimeout = 1500 * time.Millisecond

// haltCall is where PHP looks for the end of the stub: its first occurrence,
// in exactly this spelling.
const haltCall = "__HALT_COMPILER();"

// The flags of an archive and of its members, as PHP writes them.
const (
	flagSigned      = 0x10000
	flagCompression = 0xf000
	flagGzip        = 0x1000
	flagBzip2       = 0x2000

	entryFixed = 24 // size, time, stored size, CRC-32, flags, metadata length
)

// Part is one piece of an archive that is judged alone.
type Part struct {
	// Label names the part in a finding.
	Label string
	// Start and End are the part's bytes in the archive.
	Start, End int
	// Unpacked is what a compressed member holds, and nil for other parts.
	Unpacked []byte
}

// Content is what a rule sees of p.
func (p Part) Content(archive []byte) []byte {
	if p.Unpacked != nil {
		return p.Unpacked
	}
	return archive[p.Start:p.End]
}

// Detail is the line of a finding's details that names the matching part, or
// nothing for a match in a whole file.
func Detail(label string) string {
	if label == "" {
		return ""
	}
	return "\nMatched inside the PHP archive: " + label
}

// Named reports whether PHP opens or runs a file of this name as an archive.
// Under any other name the bytes can be read as a whole by something else: a
// browser shows a web page cut into members as one page.
func Named(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".phar" || contenttype.IsExecutablePHPExt(ext)
}

// Candidate reports, without parsing, whether Split may find parts in data read
// from the file called name. A command line tool often has no extension, and
// then its first line names PHP.
func Candidate(name string, data []byte) bool {
	return (Named(name) || filepath.Ext(name) == "" && bytes.HasPrefix(data, []byte("#!"))) &&
		bytes.Contains(data, []byte(haltCall))
}

// Accept direct and env invocations. A mention of PHP in the arguments
// to another interpreter says nothing about how it reads the file.
var phpShebang = regexp.MustCompile(`^#![ \t]*(?:/(?:[^/ \t\r\n]+/)*env[ \t]+(?:-S[ \t]+)?)?(?:/(?:[^/ \t\r\n]+/)*)?(?:ea-)?php(?:[0-9]+(?:\.[0-9]+)*|-cli)?(?:[ \t]|$)`)

// startsAsPHP reports whether nothing but PHP runs data from its first byte.
func startsAsPHP(data []byte) bool {
	if bytes.HasPrefix(data, []byte("#!")) {
		line, rest, ok := bytes.Cut(data, []byte("\n"))
		if !ok || bytes.ContainsAny(line, "<\r\x00") || !phpShebang.Match(line) {
			return false
		}
		data = rest
	}
	return bytes.HasPrefix(data, []byte("<?php"))
}

// UnpackLimit is shared by the splitter and the receiver of its reply.
// Cap both inputs before arithmetic so the result fits on every platform.
func UnpackLimit(size uint64, spare int) int {
	return min(MaxUnpacked, min(max(spare, 0), MaxUnpacked)+maxRatio*int(min(size, MaxUnpacked)))
}

// Split returns the parts of the PHP archive in data: the stub, the file list
// with its metadata, each member that is not empty, and the signature. The
// members may unpack to spare bytes more than the archive's size allows for.
//
// Complete means that the parts are all there is: they cover every byte in
// order, the list is true down to the size and checksum of every member, and
// PHP running the file stops at the stub's end. Otherwise the caller has to
// scan data as one piece as well. PHP opens many damaged archives, so what was
// found up to then still counts: a packed member shows nowhere else.
func Split(data []byte, spare int) (parts []Part, complete bool) {
	return split(data, spare, time.Now().Add(SplitTimeout))
}

func split(data []byte, spare int, deadline time.Time) (parts []Part, complete bool) {
	stub := haltEnd(data, deadline)
	if stub == 0 {
		return nil, false
	}
	// The words can also stand in a comment or a string. PHP then runs on
	// into the list and the members as one script.
	complete = stub <= maxStub && startsAsPHP(data[:stub]) && !isTar(data) && cmsconfig.EndsAtHalt(string(data[:stub]), deadline)
	stub += closingTag(data[stub:])

	r := reader{data: data, pos: stub}
	count, flags, _, ok := r.head()
	if !ok {
		return nil, false
	}
	listEnd := len(r.data)
	parts = []Part{
		{Label: "stub", End: stub},
		{Label: "file list", Start: stub, End: listEnd},
	}
	u := unpacker{left: int64(UnpackLimit(uint64(len(data)), spare)), deadline: deadline}
	labels := map[string]bool{}
	offset := listEnd
	for i := range count {
		nameLen := r.length()
		name := r.bytes(nameLen)
		fixed := r.bytes(entryFixed)
		if r.bad || nameLen == 0 || i == MaxMembers || !time.Now().Before(deadline) {
			return parts, false
		}
		size := binary.LittleEndian.Uint32(fixed)
		stored := binary.LittleEndian.Uint32(fixed[8:])
		sum := binary.LittleEndian.Uint32(fixed[12:])
		packing := binary.LittleEndian.Uint32(fixed[16:]) & flagCompression
		r.skip(int(binary.LittleEndian.Uint32(fixed[20:])))
		if r.bad || int64(stored) > int64(len(data)-offset) {
			return parts, false
		}
		p := Part{Label: memberLabel(name), Start: offset, End: offset + int(stored)}
		// Two members of one name, or a name PHP cannot be asked for, make a
		// finding ambiguous.
		suffix := string(name[max(0, len(name)-maxLabel):])
		if labels[suffix] || bytes.IndexByte(name, 0) >= 0 {
			complete = false
		}
		labels[suffix] = true
		offset = p.End
		sound := size == stored
		if packing != 0 {
			p.Unpacked, sound = u.unpack(data[p.Start:p.End], packing, size)
		}
		complete = complete && sound && validCRC(p.Content(data), sum, deadline)
		if p.Start != p.End {
			parts = append(parts, p)
		}
	}
	// Bytes that the list does not account for could hold anything.
	if r.pos != listEnd {
		complete = false
	}
	if flags&flagSigned == 0 {
		return parts, complete && offset == len(data) && time.Now().Before(deadline)
	}
	// The trailer must agree with the list. Its length alone cannot take
	// bytes away from a readable member.
	h, ok := signatureDigest(data[offset:])
	if !ok {
		return parts, false
	}
	parts = append(parts, Part{Label: "signature", Start: offset, End: len(data)})
	if !complete || h == nil || !hashInTime(h, data[:offset], deadline) {
		return parts, false
	}
	return parts, bytes.Equal(h.Sum(nil), data[offset:len(data)-8]) && time.Now().Before(deadline)
}

// haltEnd returns the end of the first haltCall, or 0 without one.
func haltEnd(data []byte, deadline time.Time) int {
	// Overlap windows so a call on a chunk boundary is still visible.
	for start := 0; time.Now().Before(deadline); start += workChunk {
		end := min(len(data), start+workChunk+len(haltCall)-1)
		if i := bytes.Index(data[start:end], []byte(haltCall)); i >= 0 {
			return start + i + len(haltCall)
		}
		if end == len(data) {
			break
		}
	}
	return 0
}

// Metadata returns the global metadata of the archive in data, or nil unless
// data is one whole archive with a matching digest. Bytes before the stub are
// allowed, as PHP opens such files. A message or a backup that only contains an
// archive has other bytes under the digest or behind it. PHP reads the metadata
// of an archive with damaged members too, so they are neither judged nor
// unpacked.
func Metadata(data []byte) []byte {
	deadline := time.Now().Add(SplitTimeout)
	for _, size := range []int{md5.Size, sha1.Size, sha256.Size, sha512.Size} {
		end := len(data) - 8 - size
		if end < 0 {
			break
		}
		h, ok := signatureDigest(data[end:])
		if !ok || h == nil {
			continue
		}
		stub := haltEnd(data[:end], deadline)
		if stub == 0 {
			return nil
		}
		r := reader{data: data[:end], pos: stub + closingTag(data[stub:end])}
		_, flags, meta, ok := r.head()
		if !ok || flags&flagSigned == 0 || !hashInTime(h, data[:end], deadline) || !bytes.Equal(h.Sum(nil), data[end:len(data)-8]) {
			return nil
		}
		return meta
	}
	return nil
}

// signatureDigest recognizes the trailer independently of digest validity.
// OpenSSL signatures need an external public key unavailable in a snapshot.
func signatureDigest(data []byte) (hash.Hash, bool) {
	end := len(data) - 8
	if end < 0 || !bytes.HasSuffix(data, []byte("GBMB")) {
		return nil, false
	}
	var h hash.Hash
	switch binary.LittleEndian.Uint32(data[end:]) {
	case 1:
		h = md5.New() // #nosec G401 -- legacy PHAR format checksum.
	case 2:
		h = sha1.New() // #nosec G401 -- PHP 7 format checksum.
	case 3:
		h = sha256.New()
	case 4:
		h = sha512.New()
	case 0x10, 0x11, 0x12:
		return nil, end >= 4 && int64(binary.LittleEndian.Uint32(data[end-4:])) == int64(end-4)
	default:
		return nil, false
	}
	return h, h.Size() == end
}

// isTar reports whether PHP opens data as a tar archive, with another file list
// than the one Split reads. PHP tests for it before it looks for a stub, but
// not when the file starts with an open tag.
func isTar(data []byte) bool {
	const headerSize, sumStart, sumEnd = 512, 148, 156
	if len(data) <= headerSize || bytes.HasPrefix(data, []byte("<?php")) {
		return false
	}
	sum := (sumEnd - sumStart) * int(' ')
	for i, c := range data[:headerSize] {
		if i < sumStart || i >= sumEnd {
			sum += int(c)
		}
	}
	listed := 0
	for _, c := range bytes.TrimLeft(data[sumStart:sumEnd], " ") {
		if c < '0' || c > '7' {
			break
		}
		listed = listed*8 + int(c-'0')
	}
	return listed == sum
}

// closingTag is the length of the closing tag PHP skips after the halt token.
func closingTag(s []byte) int {
	if len(s) < 3 || s[0] != ' ' && s[0] != '\n' || s[1] != '?' || s[2] != '>' {
		return 0
	}
	switch {
	case bytes.HasPrefix(s[3:], []byte("\r\n")):
		return 5
	case bytes.HasPrefix(s[3:], []byte("\n")):
		return 4
	}
	return 3
}

const workChunk = 256 << 10

func hashInTime(h hash.Hash, data []byte, deadline time.Time) bool {
	for len(data) > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		n := min(len(data), workChunk)
		if _, err := h.Write(data[:n]); err != nil {
			return false
		}
		data = data[n:]
	}
	return true
}

func validCRC(data []byte, sum uint32, deadline time.Time) bool {
	h := crc32.NewIEEE()
	return hashInTime(h, data, deadline) && h.Sum32() == sum
}

// memberLabel quotes a name the archive's author chose, so it can neither
// break a line nor pass for another part. The end of a long name has its type.
func memberLabel(name []byte) string {
	if len(name) > maxLabel {
		return "member ..." + strconv.QuoteToASCII(string(name[len(name)-maxLabel:]))
	}
	return "member " + strconv.QuoteToASCII(string(name))
}

// reader reads the file list. Any read past its end makes it bad, and every
// later read empty.
type reader struct {
	data []byte
	pos  int
	bad  bool
}

// head reads the start of the file list and ends r at the end of the list.
func (r *reader) head() (count int, flags uint32, meta []byte, ok bool) {
	size := r.length()
	if r.bad || size > len(r.data)-r.pos {
		return 0, 0, nil, false
	}
	r.data = r.data[:r.pos+size]
	count = r.length()
	version := r.bytes(2)
	flags = r.uint32()
	r.skip(r.length()) // alias
	meta = r.bytes(r.length())
	// PHP opens every version from 1.0.0 on and ignores flags it does not know.
	return count, flags, meta, !r.bad && count != 0 && version[0] >= 0x10
}

func (r *reader) bytes(n int) []byte {
	if r.bad || n < 0 || n > len(r.data)-r.pos {
		r.bad = true
		return nil
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b
}

func (r *reader) skip(n int) { r.bytes(n) }

func (r *reader) uint32() uint32 {
	if b := r.bytes(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}

// length reads a length or a count. One past the end of the data is bad here
// already, so it cannot overflow a sum later.
func (r *reader) length() int {
	n := r.uint32()
	if int64(n) > int64(len(r.data)) {
		r.bad = true
		return 0
	}
	return int(n)
}

// unpacker unpacks members within one budget for the whole archive.
type unpacker struct {
	left     int64
	deadline time.Time
}

var errTime = errors.New("out of time")

// unpack returns what packed unpacks to, as far as the budget goes. It reports
// false unless that is exactly size bytes, with nothing left over. The declared
// size never sizes a buffer.
func (u *unpacker) unpack(packed []byte, packing, size uint32) ([]byte, bool) {
	// A source hands out single bytes, so neither decoder reads ahead
	// and what is left in it is what the stream did not use.
	src := &source{r: bytes.NewReader(packed), deadline: u.deadline}
	var r io.Reader
	switch packing {
	case flagGzip:
		decoder := flate.NewReader(src)
		defer func() { _ = decoder.Close() }()
		r = decoder
	case flagBzip2:
		r = bzip2.NewReader(src)
	default:
		return []byte{}, false
	}
	// Not nil even when empty: nil means the member is not compressed.
	out := bytes.NewBuffer([]byte{})
	// Only the shared budget bounds the output. A wrong advertised size
	// makes the split incomplete, but the rest of the member is readable.
	n, err := io.Copy(out, io.LimitReader(deadlineReader{r, u.deadline}, u.left+1))
	kept := min(n, u.left)
	u.left -= kept
	return out.Bytes()[:kept], err == nil && n == int64(size) && kept == n && src.r.Len() == 0
}

// source is packed data that ends at the deadline. A stream can keep a decoder
// busy for seconds before it has a byte to return, where deadlineReader checks.
// The calls are counted: the archive's author lays out the data, and could keep
// the decoder from ever asking at a given position.
type source struct {
	r        *bytes.Reader
	deadline time.Time
	calls    int
}

func (s *source) check() error {
	if s.calls++; s.calls%1024 == 0 && !time.Now().Before(s.deadline) {
		return errTime
	}
	return nil
}

func (s *source) Read(p []byte) (int, error) {
	if err := s.check(); err != nil {
		return 0, err
	}
	return s.r.Read(p)
}

func (s *source) ReadByte() (byte, error) {
	if err := s.check(); err != nil {
		return 0, err
	}
	return s.r.ReadByte()
}

type deadlineReader struct {
	r        io.Reader
	deadline time.Time
}

func (d deadlineReader) Read(p []byte) (int, error) {
	if !time.Now().Before(d.deadline) {
		return 0, errTime
	}
	return d.r.Read(p)
}
