// Package remotedata reads replies of remote services without parsing them in
// the calling process. The body goes to an installed Reader, which has Parse
// run on it in an unprivileged worker, and only the worker's validated records
// come back. The caller's own rules on those records still apply.
package remotedata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"
)

// Kind names the format of one source's reply.
type Kind string

const (
	KindBotRanges  Kind = "bot_ranges"
	KindCloudflare Kind = "cloudflare"
	KindCountry    Kind = "country"
	KindThreatFeed Kind = "threat_feed"
	KindAbuseIPDB  Kind = "abuseipdb"
	KindUpstream   Kind = "upstream"
	KindRspamd     Kind = "rspamd"
	KindRDAP       Kind = "rdap"
)

// parsers holds the largest body of each kind, far above what its source
// sends, and the parser a worker runs on it.
var parsers = map[Kind]struct {
	maxBody int64
	parse   func(req Request, body io.Reader) ([]byte, error)
}{
	KindBotRanges:  {4 << 20, parseBotRanges},
	KindCloudflare: {1 << 20, parseCloudflare},
	KindCountry:    {16 << 20, parseCountry},
	KindThreatFeed: {10 << 20, parseThreatFeed},
	KindAbuseIPDB:  {4 << 20, parseAbuseIPDB},
	KindUpstream:   {1 << 20, parseUpstream},
	KindRspamd:     {rspamdMaxHistoryBytes, parseRspamd},
	KindRDAP:       {1 << 20, parseRDAP},
}

// MaxBody is the largest body accepted for kind.
func MaxBody(kind Kind) int64 { return parsers[kind].maxBody }

// Kinds lists every kind in a fixed order.
func Kinds() []Kind {
	kinds := make([]Kind, 0, len(parsers))
	for kind := range parsers {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return kinds
}

const (
	// MaxReplyBytes bounds what a worker returns. A canonical range can be
	// slightly longer than the text it was read from.
	MaxReplyBytes = 32 << 20
	// maxText bounds each piece of free text in a reply.
	maxText = 256
)

var (
	// ErrNoReader means nothing can parse replies outside this process.
	ErrNoReader = errors.New("no isolated parser for remote replies")
	// ErrTooLarge means the body is larger than its source ever sends.
	ErrTooLarge = errors.New("remote reply is too large")
)

// Request tells the worker what the body is.
type Request struct {
	Kind Kind `json:"kind"`
	// IP is the address a KindRspamd history is scored for.
	IP string `json:"ip,omitempty"`
}

// Reader has a body parsed in another process.
type Reader interface {
	// Read passes body to a worker and the worker's whole reply to accept. An
	// accept error rejects the reply and blames the worker.
	Read(ctx context.Context, req Request, body io.Reader, accept func(reply []byte) error) error
}

var installed atomic.Pointer[Reader]

// SetReader installs the reader. Nil removes it, after which every reply is
// refused: there is no fallback to parsing in this process.
func SetReader(r Reader) {
	if r == nil {
		installed.Store(nil)
		return
	}
	installed.Store(&r)
}

// Plain asks the server for an uncompressed body. Without it net/http asks
// for gzip and unpacks the reply in this process.
func Plain(req *http.Request) { req.Header.Set("Accept-Encoding", "identity") }

func read(ctx context.Context, req Request, body io.Reader, accept func([]byte) error) error {
	r := installed.Load()
	if r == nil {
		return ErrNoReader
	}
	return (*r).Read(ctx, req, &boundedReader{r: body, left: parsers[req.Kind].maxBody}, accept)
}

// Parse is the worker's side: it turns a body into the reply that the typed
// functions of this package check.
func Parse(req Request, body io.Reader) ([]byte, error) {
	p, ok := parsers[req.Kind]
	if !ok {
		return nil, fmt.Errorf("unknown kind %q", req.Kind)
	}
	reply, err := p.parse(req, body)
	if err != nil {
		return nil, err
	}
	if len(reply) > MaxReplyBytes {
		return nil, ErrTooLarge
	}
	return reply, nil
}

// InProcess parses in the calling process. It is for tests only.
type InProcess struct{}

func (InProcess) Read(_ context.Context, req Request, body io.Reader, accept func([]byte) error) error {
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	reply, err := Parse(req, bytes.NewReader(data))
	if err != nil {
		return err
	}
	return accept(reply)
}

// boundedReader fails instead of ending a body that is too large, so a part
// never passes as the whole.
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

// cleanText is s without control characters, which could forge log lines,
// and at most maxText bytes long. Its result is unchanged by a second pass.
func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if len(s) > maxText {
		s = strings.ToValidUTF8(s[:maxText], "")
	}
	return s
}

func checkTexts(texts ...string) error {
	for _, s := range texts {
		if s != cleanText(s) {
			return errors.New("reply text is too long or holds control characters")
		}
	}
	return nil
}

// decodeReply decodes one JSON value with known fields and nothing after it.
func decodeReply(reply []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(reply))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the reply")
	}
	return nil
}
