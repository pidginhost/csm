package threatintel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"
)

func FuzzRangeFeed(f *testing.F) {
	// Documentation ranges are refused, so an accepted one comes from the
	// built-in vendor list.
	vendor := DefaultRanges().byBot["gptbot"][0].String()
	f.Add([]byte(`{"prefixes":[{"ipv4Prefix":"` + vendor + `"},{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8::/32"}]}`))
	f.Add([]byte(`{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"},{"ipv6Prefix":"::/0"},{"ipv6Prefix":"::ffff:0:0/96"},{"ipv4Prefix":"x"}]}`))
	f.Add([]byte(`{"prefixes":[{"ipv4Prefix":"` + vendor))
	f.Add([]byte(`null`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		nets, err := ParseRangeJSON(data)
		if err != nil && nets != nil || len(nets) > maxPrefixesPerFeed {
			t.Fatalf("%d ranges with error %v", len(nets), err)
		}
		for _, n := range nets {
			ones, bits := n.Mask.Size()
			if bits != 8*len(n.IP) || ones < bits/4 || bits == 32 && ones < 16 || !n.IP.Equal(n.IP.Mask(n.Mask)) {
				t.Fatalf("range %v", n)
			}
			if n.IP.IsPrivate() || !n.IP.IsGlobalUnicast() {
				t.Fatalf("range %v is not public", n)
			}
		}
	})
}

func FuzzRspamdHistory(f *testing.F) {
	f.Add([]byte(`[{"ip":"192.0.2.1","action":"reject","score":15.5,"unix_time":1777409000.5},{"ip":"192.0.2.1","action":"no action"}]`))
	f.Add([]byte(`{"rows":[{"sender_ip":"192.0.2.1","metric_action":"add header","score":"x"}],"history":[{"ip":7,"client_ip":"192.0.2.1"}]}`))
	f.Add([]byte(`[{"ip":"192.0.2.1","action":"spam","unix_time":1e300},null]`))
	f.Add([]byte(`[{"ip":"192.0.2.1"`))
	f.Add([]byte(`[1]`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		rows, err := decodeRspamdHistory(bytes.NewReader(data))
		if err != nil {
			if rows != nil {
				t.Fatalf("rows %+v with error %v", rows, err)
			}
			return
		}
		if score := scoreRspamdHistory(rows, "192.0.2.1", time.Unix(1777409000, 0)); score < 0 || score > 100 {
			t.Fatalf("score %d from %q", score, data)
		}
		// Every rspamd version names the list differently, or not at all.
		if !json.Valid(data) || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
			return
		}
		for _, name := range []string{"rows", "history", "data"} {
			wrapped, err := decodeRspamdHistory(bytes.NewReader([]byte(`{"` + name + `":` + string(data) + `}`)))
			if err != nil || !slices.Equal(wrapped, rows) {
				t.Fatalf("%q under %s gave %+v, want %+v: %v", data, name, wrapped, rows, err)
			}
		}
	})
}

func FuzzUpstreamReply(f *testing.F) {
	f.Add([]byte(`{"ip":"192.0.2.1","score":75,"source":"upstream","ttl_sec":60}`))
	f.Add([]byte(`{"ip":"::ffff:192.0.2.1","score":100,"ttl_sec":9223372036854775807}`))
	f.Add([]byte(`{"ip":"192.0.2.2","score":75}`))
	f.Add([]byte(`{"ip":"192.0.2.1","score":101,"ttl_sec":-1}`))
	f.Add([]byte(`{"ip":"192.0.2.1","sco`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) {
		const ttl = time.Hour
		requests := 0
		u := NewUpstreamSource(UpstreamConfig{URL: "https://intel.example", CacheTTL: ttl})
		u.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			requests++
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
		})
		score, expires, err := u.scoreWithExpiry(context.Background(), "192.0.2.1")
		if err != nil {
			if score != 0 || !expires.IsZero() || u.cacheLen() != 0 {
				t.Fatalf("score %d until %v kept with error %v", score, expires, err)
			}
			return
		}
		if score < 0 || score > 100 || expires.After(time.Now().Add(ttl)) || !expires.After(time.Now().Add(-time.Minute)) {
			t.Fatalf("score %d until %v from %q", score, expires, body)
		}
		if time.Until(expires) < 30*time.Second {
			return
		}
		again, until, err := u.scoreWithExpiry(context.Background(), "192.0.2.1")
		if err != nil || again != score || !until.Equal(expires) || requests != 1 {
			t.Fatalf("second answer %d until %v after %d requests: %v", again, until, requests, err)
		}
	})
}
