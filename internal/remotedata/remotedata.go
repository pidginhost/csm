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
	"time"
	"unicode"
)

// Kind names the format of one source's reply.
type Kind string

const (
	KindBotRanges  Kind = "bot_ranges"
	KindCloudflare Kind = "cloudflare"
	KindThreatFeed Kind = "threat_feed"
	KindAbuseIPDB  Kind = "abuseipdb"
	KindUpstream   Kind = "upstream"
	KindRspamd     Kind = "rspamd"
	KindRDAP       Kind = "rdap"

	// The caller checks the signature of these first.
	KindScoredList Kind = "scored_list"
	KindRules      Kind = "rules"
	KindForge      Kind = "yara_forge"
	// KindRelease only names the archive to fetch next.
	KindRelease Kind = "release"
)

// parsers holds the largest body of each kind, far above what its source
// sends, and the parser a worker runs on it.
var parsers = map[Kind]struct {
	maxBody int64
	parse   func(req Request, body io.Reader) ([]byte, error)
}{
	KindBotRanges:  {4 << 20, parseBotRanges},
	KindCloudflare: {1 << 20, parseCloudflare},
	KindThreatFeed: {10 << 20, parseThreatFeed},
	KindAbuseIPDB:  {4 << 20, parseAbuseIPDB},
	KindUpstream:   {1 << 20, parseUpstream},
	KindRspamd:     {rspamdMaxHistoryBytes, parseRspamd},
	KindRDAP:       {1 << 20, parseRDAP},
	KindScoredList: {64 << 20, parseScoredList},
	KindRules:      {10 << 20, parseRules},
	KindForge:      {20 << 20, parseForge},
	KindRelease:    {1 << 20, parseRelease},
}

// MaxBody is the largest body accepted for kind.
func MaxBody(kind Kind) int64 { return parsers[kind].maxBody }

// MaxReply bounds a sealed reply before allocating space to read it.
// Mapped addresses can expand to dotted decimal. JSON replies have at
// most three text fields, each byte taking up to six bytes when escaped.
func MaxReply(kind Kind) int64 {
	switch kind {
	case KindCloudflare, KindBotRanges, KindThreatFeed:
		return min(2*MaxBody(kind), MaxReplyBytes)
	case KindRules:
		return MaxReplyBytes
	case KindScoredList, KindForge:
		// A record is shorter than the JSON it was read from, and an unpacked
		// tier is a few MiB.
		return maxLargeReply
	default:
		return 3*6*maxText + 256
	}
}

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
	// ParseBudget includes waiting for the kind's worker, launch and the RPC.
	ParseBudget = time.Minute
	// MaxReplyBytes bounds what a worker returns, apart from the two kinds
	// MaxReply gives more. A canonical range can be slightly longer than the
	// text it was read from.
	MaxReplyBytes = 32 << 20
	// maxLargeReply is also the largest file a worker unit may write.
	maxLargeReply = 64 << 20
	// maxText bounds each piece of free text in a reply.
	maxText = 256
)

var (
	// ErrNoReader means nothing can parse replies outside this process.
	ErrNoReader = errors.New("no isolated parser for remote replies")
	// ErrTooLarge means the body is larger than its source ever sends.
	ErrTooLarge = errors.New("remote reply is too large")
	// ErrRefused means a worker read the body and found it malformed.
	ErrRefused = errors.New("remote reply refused")
)

// Request tells the worker what the body is.
type Request struct {
	Kind Kind `json:"kind"`
	// IP is the address a KindRspamd history is scored for.
	IP string `json:"ip,omitempty"`
	// Asset is the file a KindForge archive is opened for, and Disabled the
	// rules left out of it.
	Asset    string   `json:"asset,omitempty"`
	Disabled []string `json:"disabled,omitempty"`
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

// RemoveReader detaches a worker pool only if it still owns the slot.
func RemoveReader[T interface {
	Reader
	comparable
}](r T) {
	if current := installed.Load(); current != nil && *current == Reader(r) {
		installed.CompareAndSwap(current, nil)
	}
}

// Plain asks the server for an uncompressed body. Without it net/http asks
// for gzip and unpacks the reply in this process.
func Plain(req *http.Request) { req.Header.Set("Accept-Encoding", "identity") }

// Do also rejects an encoded OK response. Some servers ignore identity,
// and a line parser could accept just the readable parts of an encoded list.
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	Plain(req)
	// #nosec G704 -- every caller takes the host from a constant or operator config.
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	if resp.Uncompressed || slices.ContainsFunc(resp.Header.Values("Content-Encoding"), func(v string) bool {
		return !strings.EqualFold(strings.TrimSpace(v), "identity")
	}) {
		_ = resp.Body.Close()
		return nil, errors.New("encoded remote reply")
	}
	return resp, nil
}

func read(ctx context.Context, req Request, body io.Reader, accept func([]byte) error) error {
	r := installed.Load()
	if r == nil {
		return ErrNoReader
	}
	err := (*r).Read(ctx, req, &boundedReader{r: body, left: MaxBody(req.Kind)}, func(reply []byte) error {
		if int64(len(reply)) > MaxReply(req.Kind) {
			return ErrTooLarge
		}
		return accept(reply)
	})
	if installed.Load() != r {
		return ErrNoReader
	}
	return err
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
	if int64(len(reply)) > MaxReply(req.Kind) {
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
		return fmt.Errorf("%w: %w", ErrRefused, err)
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

// CleanText is s without control characters, which could forge log lines,
// and at most maxText bytes long. Its result is unchanged by a second pass.
func CleanText(s string) string {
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
		if s != CleanText(s) {
			return errors.New("reply text is too long or holds control characters")
		}
	}
	return nil
}

// Workers emit compact structs with json.Marshal. Compare the encoding
// too: Unmarshal alone repairs invalid UTF-8, accepts null for integers
// and silently discards earlier values of duplicate fields.
func decodeReply(reply []byte, v any) error {
	if err := json.Unmarshal(reply, v); err != nil {
		return errors.New("invalid remote reply")
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(reply, canonical) {
		return errors.New("noncanonical remote reply")
	}
	return nil
}
