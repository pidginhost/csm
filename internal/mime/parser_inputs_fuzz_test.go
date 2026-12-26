package mime

import (
	"os"
	"path/filepath"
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
