package mime

import (
	"mime"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func FuzzSpoolMessage(f *testing.F) {
	const envelope = "id-H\nalice 1001 1001\n<a@site.example>\n0 0\n-local\n1\nb@shop.example\n\n"
	mixed := envelope + eximHdr(' ', "Subject: hi") + eximHdr(' ', "Content-Type: multipart/mixed; boundary=b")
	f.Add([]byte(mixed), []byte("id-D\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\n\r\n%PDF\r\n--b--\r\n"))
	f.Add([]byte(envelope+eximHdr(' ', "Content-Type: application/zip; name=a.zip")+eximHdr(' ', "Content-Transfer-Encoding: base64")), []byte("id-D\nUEsDBAo="))
	f.Add([]byte(envelope+eximHdr('*', "Subject: gone")+"\tfold\n"+eximHdr(' ', "Subject: here")), []byte("id-D\n"))
	f.Add([]byte(mixed), []byte("--b\r\n--b\r\n\r\n"))
	f.Add([]byte(envelope+eximHdr(' ', "Content-Type: multipart/mixed; x; boundary=b; boundary=c")), []byte("--b\r\n\r\n--b--\r\n"))
	f.Add([]byte(mixed), []byte("--b\r\nContent-Type: message/rfc822\r\n\r\nContent-Type: application/zip; name=a.zip\r\n\r\nPK\r\n--b--\r\n"))
	f.Add([]byte(envelope+eximHdr(' ', "Content-Type: multipart/mixed; boundary=\"b; charset=x")), []byte("--b\r\nContent-Disposition: attachment; filename=my file.zip\r\n\r\nPK\r\n--b--\r\n"))
	f.Add([]byte(mixed), []byte("--b\r\nContent-Type: text/plain; name=a.txt\r\nContent-Disposition: attachment; filename*0*=iso-8859-1''x; filename*1=.zip\r\n\r\nPK\r\n--b--\r\n"))
	f.Add([]byte(mixed+eximHdr(' ', "Content-Type: text/plain")), []byte("--b\r\nContent-Type: text/plain\r\nContent-Type: application/zip; name=a.zip\r\n\r\nPK\r\n--b--\r\n"))
	f.Add([]byte(envelope+eximHdr(' ', "Content-Type: multipart/digest; boundary=b")), []byte("--b\r\n\r\nContent-Type: application/zip; name=a.zip\r\n\r\nPK\r\n--b--\r\n"))
	f.Add([]byte("id-H\nalice 1001 1001\n<a@site.example>\n0 0\n-aclm _x 21\n\n012  Subject: forged\n\n1\nb@shop.example\n\n"+eximHdr(' ', "Subject: hi")), []byte("id-D\n"))
	f.Add([]byte("id-H\n"), []byte{})
	f.Fuzz(func(t *testing.T, header, body []byte) {
		dir := t.TempDir()
		headerPath, bodyPath := filepath.Join(dir, "id-H"), filepath.Join(dir, "id-D")
		for path, data := range map[string][]byte{headerPath: header, bodyPath: body} {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		limits := Limits{MaxAttachmentSize: 256, MaxArchiveDepth: 1, MaxArchiveFiles: 4, MaxExtractionSize: 512, MaxParts: 3, TempDir: t.TempDir()}
		res, err := ParseSpoolMessage(headerPath, bodyPath, limits)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Close()
		var total int64
		for _, part := range res.Parts {
			total += part.Size
			if part.Size > limits.MaxAttachmentSize {
				t.Fatalf("part of %d bytes", part.Size)
			}
		}
		if len(res.Parts) > limits.MaxParts || total > limits.MaxExtractionSize {
			t.Fatalf("%d parts with %d bytes", len(res.Parts), total)
		}
		// The header check and the attachment scan see the same subject.
		if want := ParseSpoolMIMEHeaders(header).Get("Subject"); len(header) <= maxHeaderFileBytes && res.Subject != want {
			t.Fatalf("subject %q, want %q", res.Subject, want)
		}
	})
}

// FuzzMediaHeader requires every value a strict parser reads to be found too,
// or the message to be reported as incompletely scanned.
func FuzzMediaHeader(f *testing.F) {
	for _, seed := range []string{
		`multipart/mixed; boundary="a;b"; charset=utf-8`,
		`multipart/mixed; boundary=B x; boundary="A"`,
		`multipart/mixed; boundary="B; charset=utf-8`,
		`attachment; filename="a\"b.zip"; size=1`,
		`attachment; filename="C:\dir\x.zip"`,
		`attachment; filename="a.txt"; filename*=utf-8'en'x%2Ezip`,
		`attachment; filename*0*=iso-8859-1''x; filename*1=".zip"; filename*3=y`,
		`attachment; filename="=?utf-8?B?eC56aXA=?="`,
		`attachment; filename (note) = my file.zip`,
		`attachment; foo=a"; name="x.zip" name=y`,
		`text/plain; name="`, `;=;*=`, `a/b; name*=%`, `a/b; name=\`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, v string) {
		var result ExtractionResult
		h := parseMediaHeader(v, &result)
		mediaType, params, err := mime.ParseMediaType(v)
		if err != nil || result.Partial {
			return
		}
		if h.mediaType != mediaType || h.boundary != params["boundary"] {
			t.Fatalf("%q: read %+v, want %q and boundary %q", v, h, mediaType, params["boundary"])
		}
		for _, key := range []string{"name", "filename"} {
			// The strict parser drops a first piece it cannot decode.
			want := params[key]
			if want != "" && !slices.ContainsFunc(h.names, func(name string) bool { return strings.HasSuffix(name, want) }) {
				t.Fatalf("%q: names %q lack %q", v, h.names, want)
			}
		}
	})
}
