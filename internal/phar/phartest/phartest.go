// Package phartest builds PHP archives for tests, byte for byte as the phar
// extension writes them, and with the damage a test asks for.
package phartest

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"slices"
	"strings"
)

// Stub is a stub that maps the archive and runs its first file.
const Stub = "<?php\nPhar::mapPhar('tool.phar');\nrequire 'phar://tool.phar/index.php';\n__HALT_COMPILER(); ?>\r\n"

// Member is one file of an archive. Zero fields are filled in from Data.
type Member struct {
	Name, Data string
	Meta       string
	Gzip       bool
	// Flags are added to the member's flags.
	Flags uint32
	// Stored replaces the bytes kept for Data.
	Stored []byte
	// SizeDelta and StoredDelta falsify the listed sizes, BadSum the checksum.
	SizeDelta, StoredDelta int32
	BadSum                 bool
}

// Archive describes a PHP archive.
type Archive struct {
	Stub, Alias, Meta string
	Members           []Member
	// Unsigned leaves the signature out, and Extra adds bytes before it.
	Unsigned bool
	Extra    string
	// Key is used in place of the hash, as an OpenSSL signature.
	Key string
	// CountDelta falsifies the number of members.
	CountDelta int32
	// API is the version of the format, 1.1.1 unless set.
	API [2]byte
	// Flags are added to the archive's flags.
	Flags uint32
}

// Deflate packs s as PHP packs a member.
func Deflate(s string) []byte {
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.BestCompression)
	if err != nil {
		panic(err)
	}
	if _, err = w.Write([]byte(s)); err == nil {
		err = w.Close()
	}
	if err != nil {
		panic(err)
	}
	return b.Bytes()
}

// SlowDeflate returns about size bytes of deflate data that unpack to nothing.
// Each of its blocks brings new code tables and ends at once, so a decoder works
// for seconds before it has a first byte to return.
func SlowDeflate(size int) []byte {
	var bits []byte
	put := func(v, n int) {
		for i := range n {
			bits = append(bits, byte(v>>i&1))
		}
	}
	for range 2 { // Two blocks end on a byte boundary.
		put(0b100, 3) // Not the last block, with its own code tables.
		put(0, 5)     // 257 literal codes
		put(0, 5)     // 1 distance code
		put(18-4, 4)
		// Code lengths for the symbols 16, 17, 18, 0, 8, ... 14, 1.
		for i := range 18 {
			put(map[int]int{2: 1, 3: 2, 17: 2}[i], 3)
		}
		put(0, 1)
		put(138-11, 7) // 138 unused literals
		put(0, 1)
		put(118-11, 7) // 118 more
		put(0b11, 2)   // The end of the block has a code of one bit.
		put(0b01, 2)   // No distances.
		put(0, 1)      // End of the block.
	}
	out := make([]byte, len(bits)/8)
	for i, b := range bits {
		out[i/8] |= b << (i % 8)
	}
	return bytes.Repeat(out, size/len(out))
}

// Bytes builds the archive.
func (a Archive) Bytes() []byte {
	if a.Stub == "" {
		a.Stub = Stub
	}
	u32 := binary.LittleEndian.AppendUint32
	text := func(b []byte, s string) []byte { return append(u32(b, uint32(len(s))), s...) } // #nosec G115 -- test data is small.
	flags := uint32(0x10000)
	if a.Unsigned {
		flags = 0
	}
	list := u32(nil, uint32(int32(len(a.Members))+a.CountDelta)) // #nosec G115 -- test data is small.
	if a.API == [2]byte{} {
		a.API = [2]byte{0x11, 0x10}
	}
	list = append(list, a.API[:]...)
	list = u32(list, flags|a.Flags)
	list = text(list, a.Alias)
	list = text(list, a.Meta)
	var contents []byte
	for _, m := range a.Members {
		stored := []byte(m.Data)
		memberFlags := 0o644 | m.Flags
		if m.Gzip {
			stored = Deflate(m.Data)
			memberFlags |= 0x1000
		}
		if m.Stored != nil {
			stored = m.Stored
		}
		sum := crc32.ChecksumIEEE([]byte(m.Data))
		if m.BadSum {
			sum++
		}
		list = text(list, m.Name)
		list = u32(list, uint32(int32(len(m.Data))+m.SizeDelta)) // #nosec G115 -- test data is small.
		list = u32(list, 0)
		list = u32(list, uint32(int32(len(stored))+m.StoredDelta)) // #nosec G115 -- test data is small.
		list = u32(list, sum)
		list = u32(list, memberFlags)
		list = text(list, m.Meta)
		contents = append(contents, stored...)
	}
	out := text([]byte(a.Stub), string(list))
	out = append(out, contents...)
	out = append(out, a.Extra...)
	if a.Unsigned {
		return out
	}
	if a.Key != "" {
		out = u32(append(out, a.Key...), uint32(len(a.Key))) // #nosec G115 -- test data is small.
		return append(u32(out, 0x10), "GBMB"...)
	}
	sum := sha256.Sum256(out)
	out = append(out, sum[:]...)
	return append(u32(out, 3), "GBMB"...)
}

// ProxyHead and ProxyTail are the two halves of a SOCKS proxy. Rule
// network_socks_proxy matches them together and neither alone.
const (
	ProxyHead = "<?php\n$s = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);\nsocket_write($s, chr(0x05)); // SOCKS version\n"
	ProxyTail = "socket_connect($s, $host, $port);\nsocket_write($s, $request);\n"
)

// Vendored is a tool that bundles one library with each half of the proxy.
func Vendored(gzip bool) []byte {
	return Archive{Members: []Member{
		{Name: "index.php", Data: "<?php echo 'tool';\n"},
		{Name: "vendor/a/Socks.php", Data: ProxyHead, Gzip: gzip},
		{Name: "vendor/b/Client.php", Data: "<?php\n" + ProxyTail, Gzip: gzip},
	}}.Bytes()
}

// Hidden returns archives that hold the whole proxy, each in another place or
// behind another lie. Scanning may not miss it in any of them. The labels say
// which part a scan has to name. An archive without one is scanned whole.
func Hidden() (archives map[string][]byte, labels map[string]string) {
	const proxy = ProxyHead + ProxyTail
	harmless := Member{Name: "a.php", Data: "<?php echo 1;\n"}
	one := []Member{harmless}
	halves := []Member{{Name: "a", Data: strings.TrimPrefix(ProxyHead, "<?php")}, {Name: "b", Data: ProxyTail}}
	good := Archive{Members: one}.Bytes()
	twice := slices.Clone(good)
	twice = append(twice, Archive{Stub: proxy + "__HALT_COMPILER(); ?>\n", Members: one}.Bytes()...)
	archives = map[string][]byte{
		"stub":               Archive{Stub: proxy + "__HALT_COMPILER(); ?>\n", Members: one}.Bytes(),
		"member":             Archive{Members: []Member{harmless, {Name: "b.txt", Data: proxy}}}.Bytes(),
		"packed member":      Archive{Members: []Member{harmless, {Name: "b.txt", Data: proxy, Gzip: true}}}.Bytes(),
		"archive metadata":   Archive{Meta: proxy, Members: one}.Bytes(),
		"alias":              Archive{Alias: proxy, Members: one}.Bytes(),
		"member metadata":    Archive{Members: []Member{{Name: "a", Data: "1", Meta: proxy}}}.Bytes(),
		"member name":        Archive{Members: []Member{{Name: proxy, Data: "1"}}}.Bytes(),
		"signature":          Archive{Members: one, Key: proxy}.Bytes(),
		"after the end":      append(slices.Clone(good), proxy...),
		"unlisted bytes":     Archive{Members: one, Extra: proxy}.Bytes(),
		"unlisted member":    Archive{Members: append(slices.Clone(one), halves...), CountDelta: -1}.Bytes(),
		"second archive":     twice,
		"false packed flag":  Archive{Members: []Member{harmless, {Name: "b", Data: proxy, Flags: 0x1000}}}.Bytes(),
		"after packed bytes": Archive{Members: []Member{{Name: "b", Data: "1", Flags: 0x1000, Stored: append(Deflate("1"), proxy...)}}}.Bytes(),
		"wrong checksum":     Archive{Members: []Member{halves[0], {Name: "b", Data: ProxyTail, BadSum: true}}}.Bytes(),
		// PHP runs both members as one script: the stub never ends it.
		"stub that runs on": Archive{Stub: "<?php $x = '__HALT_COMPILER(); ?>\n", Members: append([]Member{{Name: "q", Data: "';"}}, halves...)}.Bytes(),
	}
	labels = map[string]string{
		"stub": "stub", "member": `member "b.txt"`, "packed member": `member "b.txt"`,
		"archive metadata": "file list", "alias": "file list", "member metadata": "file list", "member name": "file list",
		"signature": "signature",
	}
	return archives, labels
}

// TarInside returns a file that is a sound native archive with the members a
// and b, and to PHP a tar archive whose file m.php holds first and second.
func TarInside(first, second string) []byte {
	const block = 512
	header := func(name []byte, size int) []byte {
		h := make([]byte, block)
		copy(h, name)
		copy(h[100:], "0000644\x000000000\x000000000\x00")
		copy(h[124:], fmt.Sprintf("%011o ", size))
		copy(h[136:], "00000000000 ")
		h[156] = '0'
		copy(h[257:], "ustar\x0000")
		return h
	}
	finish := func(h []byte) []byte {
		copy(h[148:], "        ")
		sum := 0
		for _, c := range h {
			sum += int(c)
		}
		copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
		return h
	}
	u32 := binary.LittleEndian.AppendUint32
	const stub = "#!/usr/bin/php\n<?php __HALT_COMPILER();"
	code := make([]byte, block)
	copy(code, first+second)
	contents := append(finish(header([]byte("m.php"), len(first+second))), code...)
	contents = append(contents, make([]byte, 2*block)...)
	a, b := contents[:block+len(first)], contents[block+len(first):]

	// The list starts in the name of the first tar file. Its alias covers the
	// rest of that header, and its members are described in that file's data.
	name := append([]byte(stub), u32(nil, uint32(2*block-len(stub)-4))...) // #nosec G115 -- test data is small.
	name = append(u32(name, 2), 0x11, 0x10)
	name = u32(name, 0)
	name = u32(name, uint32(block-len(name)-4)) // #nosec G115 -- test data is small.
	list := u32(nil, 0)
	for i, m := range [][]byte{a, b} {
		list = append(u32(list, 1), "ab"[i])
		for _, v := range []uint32{uint32(len(m)), 0, uint32(len(m)), crc32.ChecksumIEEE(m), 0o644} { // #nosec G115 -- test data is small.
			list = u32(list, v)
		}
		rest := 0
		if i == 1 {
			rest = block - len(list) - 4
		}
		list = append(u32(list, uint32(rest)), make([]byte, rest)...) // #nosec G115 -- test data is small.
	}
	return append(append(finish(header(name, block)), list...), contents...)
}

// Opened returns archives that PHP opens although something about them is
// unusual or wrong. Each has the whole proxy packed in the member b.txt, where
// a scan of the archive as one piece cannot see it.
func Opened() map[string][]byte {
	const proxy = ProxyHead + ProxyTail
	harmless := Member{Name: "a.php", Data: "<?php echo 1;\n"}
	packed := Member{Name: "b.txt", Data: proxy, Gzip: true}
	members := func(change func(*Member)) []Member {
		m := packed
		change(&m)
		return []Member{harmless, m}
	}
	both := []Member{harmless, packed}
	stub := func(s string) []byte { return Archive{Stub: s, Members: both}.Bytes() }
	const open = "<?php include 'phar://' . __FILE__ . '/b.txt'; "
	deflated := Deflate(proxy)
	return map[string][]byte{
		"version 1.0.0":        Archive{Members: both, API: [2]byte{0x10, 0}}.Bytes(),
		"version 1.1.0":        Archive{Members: both, API: [2]byte{0x11, 0}}.Bytes(),
		"version 1.2.0":        Archive{Members: both, API: [2]byte{0x12, 0}}.Bytes(),
		"unknown archive flag": Archive{Members: both, Flags: 0x80020001}.Bytes(),
		"unknown member flag":  Archive{Members: members(func(m *Member) { m.Flags = 0x80010e00 })}.Bytes(),
		"after packed bytes":   Archive{Members: members(func(m *Member) { m.Stored = append(slices.Clone(deflated), 'x') })}.Bytes(),
		"packed bytes cut":     Archive{Members: members(func(m *Member) { m.Stored = deflated[:len(deflated)-1] })}.Bytes(),
		"before the signature": Archive{Members: both, Extra: "x"}.Bytes(),
		"list with a rest":     Archive{Members: []Member{packed, harmless}, CountDelta: -1}.Bytes(),
		"name listed twice":    Archive{Members: []Member{packed, {Name: "b.txt", Data: "1"}}}.Bytes(),
		"zero byte in a name":  Archive{Members: []Member{{Name: "a\x00b", Data: "1"}, packed}}.Bytes(),
		"image first":          stub("GIF89a" + open + "__HALT_COMPILER(); ?>\n"),
		"short open tag":       stub("<?= include 'phar://' . __FILE__ . '/b.txt'; __HALT_COMPILER(); ?>\n"),
		"halt in a comment":    stub(open + "exit; // __HALT_COMPILER(); ?>\n"),
		"halt in a string":     stub(open + "exit; $a = '__HALT_COMPILER(); ?>\n"),
		"halt outside PHP":     stub(open + "exit; ?>\n__HALT_COMPILER(); ?>\n"),
		"halt in a heredoc":    stub(open + "exit; $a = <<<X\n__HALT_COMPILER(); ?>\n"),
		"padded to a megabyte": Archive{Members: members(func(m *Member) { m.Data += strings.Repeat(" ", 1<<20) })}.Bytes(),
	}
}
