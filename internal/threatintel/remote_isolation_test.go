package threatintel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/remotedata"
)

func init() { remotedata.SetReader(remotedata.InProcess{}) }

func ParseRangeJSON(data []byte) ([]*net.IPNet, error) {
	return readRangeFeed(context.Background(), bytes.NewReader(data))
}

func withoutReader(t *testing.T) {
	t.Helper()
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
}

// No reply is parsed in this process: without a worker each one is refused,
// and none is asked for in a form net/http would unpack here.
func TestRepliesAreRefusedWithoutAWorker(t *testing.T) {
	encodings := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encodings[r.URL.Path] = r.Header.Get("Accept-Encoding")
		switch r.URL.Path {
		case "/ranges":
			_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"20.42.10.176/28"}]}`))
		case "/history":
			_, _ = w.Write([]byte(`[{"ip":"192.0.2.1","action":"reject"}]`))
		default:
			_, _ = w.Write([]byte(`{"ip":"192.0.2.1","score":75}`))
		}
	}))
	defer srv.Close()
	withoutReader(t)
	ctx := context.Background()
	if nets, err := FetchRange(ctx, srv.Client(), srv.URL+"/ranges"); !errors.Is(err, remotedata.ErrNoReader) || nets != nil {
		t.Errorf("ranges = %v, %v", nets, err)
	}
	if score, err := NewRspamdSource(srv.URL, "", "").Score(ctx, "192.0.2.1"); !errors.Is(err, remotedata.ErrNoReader) || score != 0 {
		t.Errorf("rspamd = %d, %v", score, err)
	}
	upstream := NewUpstreamSource(UpstreamConfig{URL: srv.URL, CacheTTL: time.Minute, Timeout: time.Second})
	if score, err := upstream.Score(ctx, "192.0.2.1"); !errors.Is(err, remotedata.ErrNoReader) || score != 0 || upstream.cacheLen() != 0 {
		t.Errorf("upstream = %d, %v", score, err)
	}
	if len(encodings) != 3 {
		t.Errorf("requests = %v, want 3", encodings)
	}
	for path, encoding := range encodings {
		if encoding != "identity" {
			t.Errorf("%s asked for encoding %q", path, encoding)
		}
	}
}
