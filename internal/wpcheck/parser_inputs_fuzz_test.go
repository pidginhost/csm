package wpcheck

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzVersionFile(f *testing.F) {
	f.Add("<?php\n$wp_version = '6.8-alpha-59245';\n$wp_local_package = 'de_DE_formal';\n")
	f.Add("<?php\n$wp_version = '6.5.2';\n")
	f.Add("<?php\n$wp_version = '../../x';\n")
	f.Add("<?php\n$wp_version = '6.5';\n$wp_local_package = 'en_US&version=1';\n")
	f.Add("<?php\n$wp_version = '6.5")
	f.Add("")
	f.Fuzz(func(t *testing.T, file string) {
		version, locale, err := ParseVersionContent([]byte(file))
		if err != nil {
			if version != "" || locale != "" {
				t.Fatalf("%q and %q with error %v", version, locale, err)
			}
			return
		}
		// Both name a cache file and a query value.
		for _, text := range []string{version, locale} {
			if text == "" || len(text) > maxCoreVersionLength || filepath.Base(text) != text || !filepath.IsLocal(text) || url.QueryEscape(text) != text {
				t.Fatalf("accepted %q from %q", text, file)
			}
		}
	})
}

func FuzzChecksumReply(f *testing.F) {
	f.Add([]byte(`{"checksums":{"wp-login.php":"0123456789abcdef0123456789abcdef"}}`))
	f.Add([]byte(`{"checksums":{"../\ud800":"","\u0000":"x"}}`))
	f.Add([]byte(`{"checksums":false}`))
	f.Add([]byte(`{"checksums":{}}`))
	f.Add([]byte(`{"checksums":{"a`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, reply []byte) {
		sums, err := ParseChecksumResponse(reply)
		if (err == nil) != (len(sums) > 0) {
			t.Fatalf("%d checksums with error %v", len(sums), err)
		}
		if err != nil {
			return
		}
		stored, err := json.Marshal(checksumResponse{Checksums: sums})
		if err != nil {
			t.Fatal(err)
		}
		if again, err := ParseChecksumResponse(stored); err != nil || !maps.Equal(again, sums) {
			t.Fatalf("%q reads back as %q, %v", sums, again, err)
		}
	})
}

func FuzzPluginArchive(f *testing.F) {
	pack := func(tb testing.TB, name string, content []byte) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			tb.Fatal(err)
		}
		if _, err = w.Write(content); err != nil {
			tb.Fatal(err)
		}
		if err = zw.Close(); err != nil {
			tb.Fatal(err)
		}
		return buf.Bytes()
	}
	valid := pack(f, "kit/kit.php", []byte("<?php"))
	f.Add(valid, "inc/a.php", []byte("<?php // a"))
	f.Add(valid[:len(valid)-10], "../../a.php", []byte("x"))
	f.Add([]byte("PK\x05\x06"), "./a.php", []byte{})
	f.Add([]byte{}, "", []byte("x"))
	f.Fuzz(func(t *testing.T, archive []byte, name string, content []byte) {
		fetch := func(body []byte) (map[string]string, error) {
			previous := httpClient
			httpClient = &http.Client{Transport: archiveTransport(body)}
			defer func() { httpClient = previous }()
			sums, err := fetchPluginChecksumsFromURL("https://plugins.example/kit.1.0.zip", "kit")
			if (err == nil) != (len(sums) > 0) {
				t.Fatalf("%d checksums with error %v", len(sums), err)
			}
			for rel, sum := range sums {
				if raw, hexErr := hex.DecodeString(sum); hexErr != nil || len(raw) != sha256.Size || !filepath.IsLocal(rel) || filepath.Join("/kit", rel) != "/kit/"+rel {
					t.Fatalf("checksum %q for %q", sum, rel)
				}
			}
			return sums, err
		}
		_, _ = fetch(archive)
		if name == "" || strings.HasSuffix(name, "/") {
			return
		}
		sums, err := fetch(pack(t, "kit/"+name, content))
		if err != nil {
			return
		}
		want := sha256.Sum256(content)
		if len(sums) != 1 || sums[name] != hex.EncodeToString(want[:]) {
			t.Fatalf("checksums %q for %q", sums, name)
		}
	})
}

type archiveTransport []byte

func (a archiveTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(a)), Request: r}, nil
}
