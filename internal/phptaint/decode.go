package phptaint

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"hash/adler32"
	"hash/crc32"
	"io"
	"slices"
	"unicode/utf8"
)

// This file computes what PHP's own string functions return. It must agree
// with PHP byte for byte, including which malformed inputs PHP accepts: a
// stricter decoder here is a way to hide an address.

// maxDecodedBytes bounds the result of one decoding step.
const maxDecodedBytes = 64 << 10

var (
	// errNotDecoded means PHP itself returns no text for this input.
	errNotDecoded = errors.New("not decoded")
	// errMaybeDecoded comes with a text that PHP may or may not return.
	errMaybeDecoded = errors.New("maybe not decoded")
	// errDecodeOutput is an analyzer limit: the result was not computed.
	errDecodeOutput = errors.New("decode-output-limit")
)

// stringDecoder is a PHP function from one string to one string.
type stringDecoder struct {
	params []string
	// option is what the second parameter holds: base64_decode's strict
	// flag, or the greatest length a decompressor may return.
	transform func(text []byte, option, limit int) ([]byte, error)
	format    compressedFormat
}

var stringDecoders = map[string]stringDecoder{
	"base64_decode": {[]string{"string", "strict"}, decodeBase64, nil},
	"str_rot13":     {[]string{"string"}, mapBytes(rot13), nil},
	"strrev":        {[]string{"string"}, reverseBytes, nil},
	"hex2bin":       {[]string{"string"}, decodeHex, nil},
	"urldecode":     {[]string{"string"}, decodePercent(true), nil},
	"rawurldecode":  {[]string{"string"}, decodePercent(false), nil},
	"gzinflate":     {[]string{"data", "max_length"}, nil, rawFormat},
	"gzuncompress":  {[]string{"data", "max_length"}, nil, zlibFormat},
	"gzdecode":      {[]string{"data", "max_length"}, nil, gzipFormat},
}

// decodeBase64 follows PHP: unless strict, bytes outside the alphabet and
// misplaced padding are skipped, and an incomplete last group is dropped.
func decodeBase64(text []byte, strict, limit int) ([]byte, error) {
	out := make([]byte, 0, min(len(text)/4*3+3, limit+1))
	var bits uint32
	digits, padding := 0, 0
	for _, c := range text {
		if c == '=' {
			padding++
			continue
		}
		digit := base64Digit(c)
		if digit < 0 {
			if strict != 0 && !bytes.ContainsRune([]byte(" \t\r\n"), rune(c)) {
				return nil, errNotDecoded
			}
			continue
		}
		if strict != 0 && padding > 0 {
			return nil, errNotDecoded
		}
		bits = bits<<6 | uint32(digit) // #nosec G115 -- 0 to 63
		if digits++; digits%4 != 1 {
			if len(out) == limit {
				return nil, errDecodeOutput
			}
			out = append(out, byte(bits>>(6-2*((digits-1)%4)))) // #nosec G115 -- the next eight bits
		}
	}
	if strict != 0 && (digits%4 == 1 || padding > 0 && (padding > 2 || (digits+padding)%4 != 0)) {
		return nil, errNotDecoded
	}
	return out, nil
}

func base64Digit(c byte) int {
	switch {
	case 'A' <= c && c <= 'Z':
		return int(c - 'A')
	case 'a' <= c && c <= 'z':
		return int(c-'a') + 26
	case '0' <= c && c <= '9':
		return int(c-'0') + 52
	case c == '+':
		return 62
	case c == '/':
		return 63
	}
	return -1
}

func mapBytes(f func(byte) byte) func([]byte, int, int) ([]byte, error) {
	return func(text []byte, _, limit int) ([]byte, error) {
		if len(text) > limit {
			return nil, errDecodeOutput
		}
		out := make([]byte, len(text))
		for i, c := range text {
			out[i] = f(c)
		}
		return out, nil
	}
}

func rot13(c byte) byte {
	switch lower := c | 0x20; {
	case 'a' <= lower && lower <= 'm':
		return c + 13
	case 'n' <= lower && lower <= 'z':
		return c - 13
	}
	return c
}

func reverseBytes(text []byte, _, limit int) ([]byte, error) {
	if len(text) > limit {
		return nil, errDecodeOutput
	}
	out := slices.Clone(text)
	slices.Reverse(out)
	return out, nil
}

func decodeHex(text []byte, _, limit int) ([]byte, error) {
	if len(text)%2 != 0 {
		return nil, errNotDecoded
	}
	if len(text)/2 > limit {
		return nil, errDecodeOutput
	}
	out := make([]byte, 0, len(text)/2)
	for i := 0; i < len(text); i += 2 {
		high, low := hexDigit(text[i]), hexDigit(text[i+1])
		if high < 0 || low < 0 {
			return nil, errNotDecoded
		}
		out = append(out, byte(high<<4|low)) // #nosec G115 -- two hex digits
	}
	return out, nil
}

func hexDigit(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func decodePercent(plus bool) func([]byte, int, int) ([]byte, error) {
	return func(text []byte, _, limit int) ([]byte, error) {
		out := make([]byte, 0, min(len(text), limit))
		for i := 0; i < len(text); i++ {
			if len(out) == limit {
				return nil, errDecodeOutput
			}
			c := text[i]
			switch {
			case c == '+' && plus:
				c = ' '
			case c == '%' && i+2 < len(text) && hexDigit(text[i+1]) >= 0 && hexDigit(text[i+2]) >= 0:
				c = byte(hexDigit(text[i+1])<<4 | hexDigit(text[i+2])) // #nosec G115 -- two hex digits
				i += 2
			}
			out = append(out, c)
		}
		return out, nil
	}
}

// A compressed format is the length of its header, or -1, and a check of what
// follows the data. PHP ignores anything after that.
type compressedFormat func(in []byte) (header int, check func(rest, out []byte) bool)

// A file can contain many small, distinct compressed inputs. Reuse the
// DEFLATE window within one analysis, even for malformed streams.
type inflateWork struct {
	reader    io.ReadCloser
	window    []byte
	discarded int
}

func (d stringDecoder) run(in []byte, option, limit int) ([]byte, error) {
	return d.apply(in, option, limit, &inflateWork{})
}

func (d stringDecoder) apply(in []byte, option, limit int, work *inflateWork) ([]byte, error) {
	if d.format != nil {
		return inflate(d.format, in, option, limit, work)
	}
	return d.transform(in, option, limit)
}

// inflate reports errMaybeDecoded for truncated data that ends well only with
// the zero byte below. PHP gives up if its buffer fills at the same time.
func inflate(format compressedFormat, in []byte, most, limit int, work *inflateWork) ([]byte, error) {
	// PHP hands zlib the string with its terminating zero byte, so data
	// that lacks a final zero still decodes.
	in = append(slices.Clip(in), 0)
	header, check := format(in)
	if header < 0 || most < 0 {
		return nil, errNotDecoded
	}
	rest := bytes.NewReader(in[header:])
	if work.reader == nil {
		work.reader = flate.NewReader(rest)
		work.window = make([]byte, 32<<10)
	} else if err := work.reader.(flate.Resetter).Reset(rest, nil); err != nil {
		return nil, err
	}
	defer func() { _ = work.reader.Close() }()
	php := inflateCapacity(len(in), most)
	// flate fills its window before it returns even a one-byte read.
	// Count all bytes it produced, including a rejected final block.
	var out []byte
	for {
		n, err := work.reader.Read(work.window)
		total := len(out) + n
		if total > limit && limit < php {
			work.discarded += total - limit
			return nil, errDecodeOutput
		}
		if total > php || err != nil && err != io.EOF {
			work.discarded += total
			return nil, errNotDecoded
		}
		out = append(out, work.window[:n]...)
		if err == io.EOF {
			break
		}
	}
	switch {
	case check != nil && !check(in[len(in)-rest.Len():], out):
		work.discarded += len(out)
		return nil, errNotDecoded
	case check == nil && rest.Len() == 0:
		return out, errMaybeDecoded
	}
	return out, nil
}

// inflateCapacity is the longest result PHP returns for an input of n bytes.
// PHP starts with a buffer the size of the input and grows it by an eighth up
// to a hundred times, or until the requested length is reached.
func inflateCapacity(n, most int) int {
	size := n
	if most > 0 {
		size = min(n, most)
	}
	for round := 1; round < 100 && (most == 0 || size < most) && size < MaxSourceBytes; round++ {
		size += size>>3 + 1
	}
	return size
}

func rawFormat([]byte) (int, func(rest, out []byte) bool) { return 0, nil }

func zlibFormat(in []byte) (int, func(rest, out []byte) bool) {
	if len(in) < 2 || in[0]&15 != 8 || in[0]>>4 > 7 || in[1]&0x20 != 0 || binary.BigEndian.Uint16(in)%31 != 0 {
		return -1, nil
	}
	return 2, func(rest, out []byte) bool {
		return len(rest) >= 4 && binary.BigEndian.Uint32(rest) == adler32.Checksum(out)
	}
}

// gzipFormat reads the header itself: compress/gzip rejects long names that
// PHP accepts.
func gzipFormat(in []byte) (int, func(rest, out []byte) bool) {
	const headerCRC, extra, name, comment, reserved = 2, 4, 8, 16, 0xe0
	if len(in) < 10 || in[0] != 0x1f || in[1] != 0x8b || in[2] != 8 || in[3]&reserved != 0 {
		return -1, nil
	}
	flags, at := in[3], 10
	if flags&extra != 0 {
		if len(in) < at+2 {
			return -1, nil
		}
		at += 2 + int(binary.LittleEndian.Uint16(in[at:]))
	}
	for _, field := range []byte{name, comment} {
		if flags&field == 0 {
			continue
		}
		if at > len(in) {
			return -1, nil
		}
		end := bytes.IndexByte(in[at:], 0)
		if end < 0 {
			return -1, nil
		}
		at += end + 1
	}
	if flags&headerCRC != 0 {
		if len(in) < at+2 || uint32(binary.LittleEndian.Uint16(in[at:])) != crc32.ChecksumIEEE(in[:at])&0xffff {
			return -1, nil
		}
		at += 2
	}
	if at > len(in) {
		return -1, nil
	}
	return at, func(rest, out []byte) bool {
		return len(rest) >= 8 && binary.LittleEndian.Uint32(rest) == crc32.ChecksumIEEE(out) &&
			binary.LittleEndian.Uint32(rest[4:]) == uint32(len(out)) // #nosec G115 -- bounded by the limit
	}
}

// unescape is the text a PHP string literal stands for. quote is the
// delimiter, or 0 in a heredoc. It reports false for a literal PHP cannot
// parse. Text without a backslash is returned as it is.
func unescape(text []byte, quote byte) ([]byte, bool) {
	return unescapeLiteral(text, quote, nil)
}

// When supplied, plain is a copy of the literal with escapes masked out.
// The last digit of a hex escape, for example, cannot start a scheme.
func unescapeLiteral(text []byte, quote byte, plain []byte) ([]byte, bool) {
	at := bytes.IndexByte(text, '\\')
	if at < 0 {
		return text, true
	}
	out := append(make([]byte, 0, len(text)), text[:at]...)
	for i := at; i < len(text); i++ {
		c := text[i]
		if c != '\\' || i+1 == len(text) {
			out = append(out, c)
			continue
		}
		start := i
		i++
		c = text[i]
		if quote == '\'' {
			if c != '\\' && c != quote {
				out = append(out, '\\')
			}
			out = append(out, c)
			continue
		}
		switch b := simpleEscapes[c]; {
		case b != 0 && (c != '"' || quote == '"'):
			out = append(out, b)
		case '0' <= c && c <= '7':
			value := 0
			end := min(i+3, len(text))
			for ; i < end && '0' <= text[i] && text[i] <= '7'; i++ {
				value = value<<3 | int(text[i]-'0')
			}
			i--
			out = append(out, byte(value)) // #nosec G115 -- PHP keeps the low byte
		case (c == 'x' || c == 'X') && i+1 < len(text) && hexDigit(text[i+1]) >= 0:
			i++
			value := hexDigit(text[i])
			if i+1 < len(text) && hexDigit(text[i+1]) >= 0 {
				i++
				value = value<<4 | hexDigit(text[i])
			}
			out = append(out, byte(value)) // #nosec G115 -- two hex digits
		case c == 'u' && i+1 < len(text) && text[i+1] == '{':
			value, digits := 0, 0
			for i += 2; i < len(text) && hexDigit(text[i]) >= 0; i++ {
				if value = value<<4 | hexDigit(text[i]); value > utf8.MaxRune {
					return nil, false
				}
				digits++
			}
			if digits == 0 || i == len(text) || text[i] != '}' {
				return nil, false
			}
			out = appendCodePoint(out, value)
		default:
			out = append(out, '\\', c)
			continue
		}
		if plain != nil {
			clear(plain[start : i+1])
		}
	}
	return out, true
}

var simpleEscapes = [256]byte{
	'n': '\n', 't': '\t', 'r': '\r', 'v': '\v', 'e': 0x1b, 'f': '\f', '\\': '\\', '$': '$', '"': '"',
}

// appendCodePoint encodes surrogates too, which utf8.AppendRune replaces.
func appendCodePoint(out []byte, r int) []byte {
	if 0xd800 <= r && r <= 0xdfff {
		return append(out, 0xe0|byte(r>>12), 0x80|byte(r>>6&0x3f), 0x80|byte(r&0x3f)) // #nosec G115 -- masked
	}
	return utf8.AppendRune(out, rune(r)) // #nosec G115 -- at most utf8.MaxRune
}
