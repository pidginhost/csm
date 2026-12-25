package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/remotedata"

	"github.com/pidginhost/csm/internal/geoip/geoiptest"
)

func FuzzRDAPReply(f *testing.F) {
	f.Add([]byte(`{"name":"NET","country":"RO","entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Example"]]]}]}`), "Example Org")
	f.Add([]byte(`{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn"],[1,2,3,4],["fn",{},"text",7]]]}]}`), "\"\x00\u202e")
	f.Add([]byte(`{"name":"NET"`), "")
	f.Add([]byte{}, "x")
	f.Fuzz(func(t *testing.T, reply []byte, org string) {
		swapGeoipTransport(t, &rdapRoundTripper{status: http.StatusOK, body: reply})
		info, err := fetchRDAP("192.0.2.1")
		if err != nil && (info != Info{} || !errors.Is(err, errRDAPLookupIncomplete)) {
			t.Fatalf("%+v with error %v", info, err)
		}
		if err == nil && !json.Valid(reply) {
			t.Fatalf("%+v from a reply that is not JSON", info)
		}
		if !utf8.ValidString(org) {
			return
		}
		body, err := json.Marshal(map[string]any{"name": org, "country": org, "entities": []any{
			map[string]any{"roles": []string{"abuse"}, "vcardArray": []any{"vcard", []any{[]any{"fn", map[string]any{}, "text", org}}}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(body)) > remotedata.MaxBody(remotedata.KindRDAP) {
			return
		}
		swapGeoipTransport(t, &rdapRoundTripper{status: http.StatusOK, body: body})
		if info, err = fetchRDAP("192.0.2.1"); err != nil || info.RDAPName != info.RDAPOrg || info.RDAPCountry != info.RDAPOrg {
			t.Fatalf("%q came back as %+v, %v", org, info, err)
		}
		// Registry text comes back as sent, less what could forge a log line
		// or fill the page.
		want := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, org)
		if len(want) > 256 {
			if len(info.RDAPOrg) > 256 || len(info.RDAPOrg) < 253 || !strings.HasPrefix(want, info.RDAPOrg) {
				t.Fatalf("%q was cut to %q", want, info.RDAPOrg)
			}
			return
		}
		if info.RDAPOrg != want {
			t.Fatalf("%q came back as %q", org, info.RDAPOrg)
		}
	})
}

func FuzzMMDBArchive(f *testing.F) {
	const edition = "GeoLite2-City"
	pack := func(tb testing.TB, content []byte) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, file := range []struct {
			name string
			body []byte
		}{{"db/COPYRIGHT.txt", []byte("x")}, {"db/" + edition + ".mmdb", content}} {
			if err := tw.WriteHeader(&tar.Header{Name: file.name, Size: int64(len(file.body)), Mode: 0o600}); err != nil {
				tb.Fatal(err)
			}
			if _, err := tw.Write(file.body); err != nil {
				tb.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			tb.Fatal(err)
		}
		return buf.Bytes()
	}
	valid := pack(f, []byte("not a real mmdb"))
	f.Add(valid, []byte("content"), uint16(0xffff))
	f.Add(valid[:700], bytes.Repeat([]byte("c"), 1500), uint16(2200))
	f.Add([]byte("not a tar"), []byte{}, uint16(600))
	f.Add([]byte{}, []byte("c"), uint16(0))
	f.Fuzz(func(t *testing.T, archive, content []byte, cut uint16) {
		dest := filepath.Join(t.TempDir(), "db.mmdb")
		unpack := func(plain []byte) error {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write(plain); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			return extractMMDB(&buf, dest, edition)
		}
		if err := extractMMDB(bytes.NewReader(archive), dest, edition); err == nil {
			if _, statErr := os.Stat(dest); statErr != nil {
				t.Fatal(statErr)
			}
		}
		if err := unpack(archive); err == nil && !bytes.Contains(archive, []byte(edition+".mmdb")) {
			t.Fatal("unpacked a database the archive does not name")
		}
		// A download that stops early never passes as a whole database.
		whole := pack(t, content)
		cutAt := min(int(cut), len(whole))
		err := unpack(whole[:cutAt])
		if err != nil {
			if cutAt == len(whole) {
				t.Fatal(err)
			}
			return
		}
		if got, readErr := os.ReadFile(dest); readErr != nil || !bytes.Equal(got, content) {
			t.Fatalf("unpacked %d of %d bytes, error %v", len(got), len(content), readErr)
		}
	})
}

// A damaged database gives an error or ranges that read back, never a crash.
func FuzzCountryRanges(f *testing.F) {
	valid := geoiptest.Database(f, map[string][]string{"RO": {"192.0.2.0/25", "192.0.2.128/25", "2001:db8::/32"}, "": {"198.51.100.0/24"}})
	f.Add(valid)
	f.Add(valid[:len(valid)/2])
	f.Add([]byte("\xab\xcd\xefMaxMind.com"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, db []byte) {
		var out bytes.Buffer
		if _, err := WriteCountryRanges(&out, db, []string{"RO"}); err != nil {
			return
		}
		if _, err := ParseCountryRanges(out.Bytes(), []string{"RO"}); err != nil && !bytes.Contains(out.Bytes(), []byte("/0\n")) {
			t.Fatalf("%v in %q", err, out.Bytes())
		}
	})
}

// Whatever a worker sends, only canonical, ordered and separate ranges pass.
func FuzzCountryRangeText(f *testing.F) {
	f.Add([]byte("RO 192.0.2.0/24\nRO 2001:db8::/32\n"))
	f.Add([]byte("RO 0.0.0.0/0\n"))
	f.Add([]byte("DE 192.0.2.0/24"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ParseCountryRanges(data, []string{"RO"})
		if err != nil {
			return
		}
		var again bytes.Buffer
		for i, p := range got["RO"] {
			if p.Bits() == 0 || p != p.Masked() || i > 0 && (got["RO"][i-1].Overlaps(p) || !got["RO"][i-1].Addr().Less(p.Addr())) {
				t.Fatalf("accepted %v", got["RO"])
			}
			again.WriteString("RO " + p.String() + "\n")
		}
		if !bytes.Equal(again.Bytes(), data) {
			t.Fatalf("%q reads back as %q", data, again.Bytes())
		}
	})
}
