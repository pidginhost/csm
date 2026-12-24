package central

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"testing"
)

func FuzzServiceReply(f *testing.F) {
	f.Add(http.StatusOK, []byte(`{"version":1}`))
	f.Add(http.StatusOK, bytes.Repeat([]byte("a"), 200))
	f.Add(http.StatusOK, []byte("\x1f\x8b\x08\x00"))
	f.Add(http.StatusFound, []byte("moved"))
	f.Add(http.StatusOK, []byte{})
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		const limit = 64
		fetch := func(encoding string, sent []byte) (response, error) {
			c := &Client{cfg: Config{HTTP: &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Encoding": {encoding}}, Body: io.NopCloser(bytes.NewReader(sent)), Request: r}, nil
			})}}}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://central.example/", nil)
			if err != nil {
				t.Fatal(err)
			}
			return c.do(req, limit)
		}
		var packed bytes.Buffer
		zw := gzip.NewWriter(&packed)
		if _, err := zw.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		// One byte past the limit is what tells the caller a body is too long.
		want := body[:min(len(body), limit+1)]
		if status != http.StatusOK {
			want = nil
		}
		for encoding, sent := range map[string][]byte{"": body, "GZIP": packed.Bytes()} {
			if got, err := fetch(encoding, sent); err != nil || got.status != status || !bytes.Equal(got.body, want) {
				t.Fatalf("encoding %q: %d, %q, %v, want %q", encoding, got.status, got.body, err, want)
			}
		}
		if got, err := fetch("gzip", body); len(got.body) > limit+1 || (err != nil && got.body != nil) {
			t.Fatalf("%d bytes of a body that claims gzip, error %v", len(got.body), err)
		}
	})
}
