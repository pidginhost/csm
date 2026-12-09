package central

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// reply is one canned answer of the fake central service.
type reply struct {
	status int
	header map[string]string
	body   []byte
	// gzip compresses the body when the request accepts gzip.
	gzip bool
	// wait delays the headers; trickle spreads the body over that long.
	wait, trickle time.Duration
}

// recorded is one request the fake received.
type recorded struct {
	method, path, query string
	header              http.Header
}

// fakeCentral serves the discovery document and the list endpoint from
// fields a test sets, and records every request.
type fakeCentral struct {
	*httptest.Server
	mu        sync.Mutex
	discovery reply
	// lists are answered in order; the last one repeats.
	lists []reply
	reqs  []recorded
}

func newFakeCentral(t *testing.T) *fakeCentral {
	f := &fakeCentral{}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeCentral) discoveryURL() string { return f.URL + "/.well-known/csm-discovery" }

func (f *fakeCentral) listURL() string { return f.URL + "/v2/list" }

func (f *fakeCentral) setDiscovery(r reply) {
	f.mu.Lock()
	f.discovery = r
	f.mu.Unlock()
}

func (f *fakeCentral) setLists(rs ...reply) {
	f.mu.Lock()
	f.lists = rs
	f.mu.Unlock()
}

func (f *fakeCentral) requests(path string) []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []recorded
	for _, r := range f.reqs {
		if r.path == path {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeCentral) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, recorded{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, header: r.Header.Clone()})
	var rep reply
	switch r.URL.Path {
	case "/.well-known/csm-discovery":
		rep = f.discovery
	case "/v2/list":
		if len(f.lists) > 0 {
			rep = f.lists[0]
			if len(f.lists) > 1 {
				f.lists = f.lists[1:]
			}
		}
	default:
		rep = reply{status: http.StatusNotFound}
	}
	f.mu.Unlock()
	for k, v := range rep.header {
		if v == "" {
			// A nil value suppresses a header the server adds, such as Date.
			w.Header()[http.CanonicalHeaderKey(k)] = nil
			continue
		}
		w.Header().Set(k, v)
	}
	body := rep.body
	if rep.gzip && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(body)
		_ = zw.Close()
		body = buf.Bytes()
		w.Header().Set("Content-Encoding", "gzip")
	}
	status := rep.status
	if status == 0 {
		status = http.StatusOK
	}
	time.Sleep(rep.wait)
	w.WriteHeader(status)
	if rep.trickle <= 0 {
		_, _ = w.Write(body)
		return
	}
	const chunks = 10
	step := max(1, (len(body)+chunks-1)/chunks)
	for i := 0; i < len(body); i += step {
		if _, err := w.Write(body[i:min(i+step, len(body))]); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		time.Sleep(rep.trickle / chunks)
	}
}
