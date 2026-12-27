// Package phartest builds PHP archives for tests, byte for byte as the phar
// extension writes them, and with the damage a test asks for.
package phartest

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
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
	list = append(list, 0x11, 0x10)
	list = u32(list, flags)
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
