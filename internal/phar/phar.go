// Package phar splits a PHP archive (PHAR) into the files it holds, so a
// content rule judges each of them alone, as it would on disk.
package phar

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/cmsconfig"
	"github.com/pidginhost/csm/internal/contenttype"
)

// Limits on one archive. Past any of them it is not split.
const (
	// MaxMembers bounds the files one archive may list.
	MaxMembers = 20_000
	// MaxUnpacked bounds the bytes all compressed members unpack to.
	MaxUnpacked = 40 << 20
	// maxStub bounds the source that is copied and read as PHP.
	maxStub = 1 << 20
	// maxLabel bounds the part of a member's name that a finding quotes.
	maxLabel = 200
)

// splitTimeout bounds the unpacking of one archive. Tests shorten it.
var splitTimeout = 5 * time.Second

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

// Part is one piece of an archive that is judged alone. The parts of an
// archive cover every byte of it, in order and without overlap.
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

// Candidate reports, without parsing, whether Split may succeed on data read
// from the file called name. A command line tool often has no extension, and
// then its first line names PHP.
func Candidate(name string, data []byte) bool {
	return (Named(name) || filepath.Ext(name) == "" && bytes.HasPrefix(data, []byte("#!"))) &&
		startsAsPHP(data) && bytes.Contains(data, []byte(haltCall))
}

// startsAsPHP reports whether nothing but PHP runs data from its first byte.
func startsAsPHP(data []byte) bool {
	if bytes.HasPrefix(data, []byte("#!")) {
		line, rest, ok := bytes.Cut(data, []byte("\n"))
		if !ok || !bytes.Contains(line, []byte("php")) || bytes.IndexByte(line, '<') >= 0 {
			return false
		}
		data = rest
	}
	return bytes.HasPrefix(data, []byte("<?php"))
}

// Split returns the parts of the PHP archive in data: the stub, the file list
// with its metadata, each member that is not empty, and the signature. It
// reports false unless the file list is complete and true, down to the size
// and checksum of every member, and PHP running the file stops at the stub's
// end. The caller then has to scan data as one piece.
func Split(data []byte) ([]Part, bool) {
	if !startsAsPHP(data) {
		return nil, false
	}
	stub := bytes.Index(data, []byte(haltCall))
	if stub < 0 || stub > maxStub {
		return nil, false
	}
	stub += len(haltCall)
	// The words can also stand in a comment or a string. PHP then runs on
	// into the list and the members as one script.
	if !cmsconfig.EndsAtHalt(string(data[:stub])) {
		return nil, false
	}
	stub += closingTag(data[stub:])

	r := reader{data: data, pos: stub}
	listLen := r.length()
	listEnd := r.pos + listLen
	if r.bad || listEnd > len(data) {
		return nil, false
	}
	r.data = data[:listEnd]
	count := r.length()
	r.skip(2) // API version
	flags := r.uint32()
	r.skip(r.length()) // alias
	r.skip(r.length()) // metadata
	if r.bad || count == 0 || count > MaxMembers {
		return nil, false
	}
	membersEnd, ok := signatureStart(data, flags)
	if !ok {
		return nil, false
	}

	parts := []Part{
		{Label: "stub", End: stub},
		{Label: "file list", Start: stub, End: listEnd},
	}
	u := unpacker{left: MaxUnpacked, deadline: time.Now().Add(splitTimeout)}
	offset := listEnd
	for range count {
		nameLen := r.length()
		name := r.bytes(nameLen)
		fixed := r.bytes(entryFixed)
		if r.bad || nameLen == 0 {
			return nil, false
		}
		size := binary.LittleEndian.Uint32(fixed)
		stored := binary.LittleEndian.Uint32(fixed[8:])
		sum := binary.LittleEndian.Uint32(fixed[12:])
		packing := binary.LittleEndian.Uint32(fixed[16:]) & flagCompression
		r.skip(int(binary.LittleEndian.Uint32(fixed[20:])))
		if r.bad || int64(stored) > int64(membersEnd-offset) {
			return nil, false
		}
		p := Part{Label: memberLabel(name), Start: offset, End: offset + int(stored)}
		offset = p.End
		if packing == 0 {
			if size != stored {
				return nil, false
			}
		} else if p.Unpacked, ok = u.unpack(data[p.Start:p.End], packing, size); !ok {
			return nil, false
		}
		content := p.Content(data)
		if crc32.ChecksumIEEE(content) != sum {
			return nil, false
		}
		if p.Start != p.End {
			parts = append(parts, p)
		}
	}
	// Bytes that the list does not account for could hold anything.
	if r.pos != listEnd || offset != membersEnd {
		return nil, false
	}
	if membersEnd != len(data) {
		parts = append(parts, Part{Label: "signature", Start: membersEnd, End: len(data)})
	}
	return parts, true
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

// signatureStart is where the members have to end.
func signatureStart(data []byte, flags uint32) (int, bool) {
	if flags&flagSigned == 0 {
		return len(data), true
	}
	end := len(data) - 8 // signature type, magic
	if end < 0 || !bytes.HasSuffix(data, []byte("GBMB")) {
		return 0, false
	}
	var size int64
	switch binary.LittleEndian.Uint32(data[end:]) {
	case 1: // MD5
		size = 16
	case 2: // SHA-1
		size = 20
	case 3: // SHA-256
		size = 32
	case 4: // SHA-512
		size = 64
	case 0x10, 0x11, 0x12: // OpenSSL, with the length written after it
		if end < 4 {
			return 0, false
		}
		size = 4 + int64(binary.LittleEndian.Uint32(data[end-4:]))
	default:
		return 0, false
	}
	if size > int64(end) {
		return 0, false
	}
	return end - int(size), true
}

// memberLabel quotes a name the archive's author chose, so it can neither
// break a line nor pass for another part.
func memberLabel(name []byte) string {
	return "member " + strconv.QuoteToASCII(string(name[:min(len(name), maxLabel)]))
}

// reader reads the file list. Any read past its end makes it bad, and every
// later read empty.
type reader struct {
	data []byte
	pos  int
	bad  bool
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

// unpack returns the contents of a member only when packed holds exactly size
// bytes and nothing else. The declared size never sizes a buffer.
func (u *unpacker) unpack(packed []byte, packing, size uint32) ([]byte, bool) {
	if int64(size) > u.left {
		return nil, false
	}
	u.left -= int64(size)
	// A bytes.Reader hands out single bytes, so neither decoder reads ahead
	// and what is left in it is what the stream did not use.
	src := bytes.NewReader(packed)
	var r io.Reader
	switch packing {
	case flagGzip:
		r = flate.NewReader(src)
	case flagBzip2:
		r = bzip2.NewReader(src)
	default:
		return nil, false
	}
	// Not nil even when empty: nil means the member is not compressed.
	out := bytes.NewBuffer([]byte{})
	n, err := io.Copy(out, io.LimitReader(deadlineReader{r, u.deadline}, int64(size)+1))
	if err != nil || n != int64(size) || src.Len() != 0 {
		return nil, false
	}
	return out.Bytes(), true
}

type deadlineReader struct {
	r        io.Reader
	deadline time.Time
}

func (d deadlineReader) Read(p []byte) (int, error) {
	if time.Now().After(d.deadline) {
		return 0, errTime
	}
	return d.r.Read(p)
}
