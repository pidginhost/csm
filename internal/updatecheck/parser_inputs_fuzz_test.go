package updatecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type replyWith []byte

func (body replyWith) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

func FuzzGitHubRelease(f *testing.F) {
	f.Add([]byte(`{"tag_name":"v4.21.0","draft":false}`), "4.21.0")
	f.Add([]byte(`{"tag_name":" "}`), "vv1")
	f.Add([]byte(`{"tag_name":"v"}`), "v")
	f.Add([]byte(`{"tag_name":7}`), "\"")
	f.Add([]byte(`{"tag_name":"v4.2`), "")
	f.Add([]byte{}, "\n")
	f.Fuzz(func(t *testing.T, body []byte, version string) {
		latest := func(body []byte) (string, error) {
			return fetchGitHubLatest(context.Background(), &http.Client{Transport: replyWith(body)}, "https://releases.example/latest")
		}
		if got, err := latest(body); (err == nil) != (got != "") {
			t.Fatalf("version %q with error %v from %q", got, err, body)
		}
		version = strings.TrimSpace(strings.ToValidUTF8(version, "?"))
		if version == "" {
			return
		}
		release, err := json.Marshal(map[string]string{"tag_name": "v" + version})
		if err != nil {
			t.Fatal(err)
		}
		got, err := latest(release)
		if len(release) > maxReleaseBytes {
			if err == nil || got != "" {
				t.Fatal("accepted oversized release")
			}
			return
		}
		if err != nil || got != version {
			t.Fatalf("version %q, want %q: %v", got, version, err)
		}
	})
}
