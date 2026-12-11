package threatintel

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The upstream response could set its own cache lifetime with no ceiling: a
// misconfigured or compromised panel pinning a score of 100 for a year kept
// an address flagged (and re-blocked after every expiry) until a restart.
// The operator's cache_ttl is the ceiling.
func TestUpstreamResponseTTLIsCappedByConfig(t *testing.T) {
	for _, tc := range []struct {
		name    string
		seconds int64
	}{
		{"year", 365 * 24 * 3600},
		{"largest integer", math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := NewUpstreamSource(UpstreamConfig{URL: "https://example.test", CacheTTL: time.Minute, Timeout: time.Second})
			src.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				var body strings.Builder
				_ = json.NewEncoder(&body).Encode(map[string]interface{}{
					"ip": req.URL.Query().Get("ip"), "score": 100, "source": "upstream", "ttl_sec": tc.seconds,
				})
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body.String())),
					Header:     make(http.Header),
					Request:    req,
				}, nil
			})}

			before := time.Now()
			if _, err := src.Score(context.Background(), "203.0.113.9"); err != nil {
				t.Fatal(err)
			}
			agg := NewAggregator()
			agg.Register(src)
			result, err := agg.Score(context.Background(), "203.0.113.9")
			if err != nil {
				t.Fatal(err)
			}
			src.mu.Lock()
			entry, ok := src.cache["203.0.113.9"]
			src.mu.Unlock()
			if !ok {
				t.Fatal("score not cached")
			}
			if entry.expires.After(time.Now().Add(time.Minute)) || entry.expires.Before(before.Add(time.Minute)) {
				t.Fatalf("upstream expiry %v outside the configured cache lifetime", entry.expires)
			}
			if result.AggregatedScore != entry.score || !result.Expires.Equal(entry.expires) {
				t.Fatalf("cached aggregate %+v differs from upstream claim %+v", result, entry)
			}
		})
	}
}
