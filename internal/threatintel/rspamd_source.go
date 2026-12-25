package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/spamscore"
)

// rspamd keeps 200 rows by default. The row limit bounds the memory a history
// of tiny rows would take.
const (
	rspamdMaxHistoryBytes = 32 << 20
	rspamdMaxHistoryRows  = 100_000
)

// RspamdSource queries rspamd's rolling history and returns a score
// 0..100 derived only from rows matching the requested IP.
//
// Token resolution reads the process environment at Score time. External
// environment changes require a daemon restart.
type RspamdSource struct {
	url      string
	token    string // static token from config (may be empty)
	tokenEnv string // env var name to consult at query time
	client   *http.Client
}

func NewRspamdSource(url, token, tokenEnv string) *RspamdSource {
	return &RspamdSource{
		url:      url,
		token:    token,
		tokenEnv: tokenEnv,
		client:   &http.Client{Timeout: 5 * time.Second},
	}
}

func (s *RspamdSource) Name() string { return "rspamd" }

// resolveToken reads the env var (if set) at query time, falling back to
// the static token. External environment changes require a daemon restart.
func (s *RspamdSource) resolveToken() string {
	if s.tokenEnv != "" {
		if v := os.Getenv(s.tokenEnv); v != "" {
			return v
		}
	}
	return s.token
}

type rspamdHistoryRow struct {
	IP       string
	Action   string
	Score    float64
	UnixTime float64
}

func (r *rspamdHistoryRow) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	r.IP = firstJSONString(raw, "ip", "sender_ip", "client_ip")
	r.Action = firstJSONString(raw, "action", "metric_action")
	r.Score = firstJSONFloat(raw, "score")
	r.UnixTime = firstJSONFloat(raw, "unix_time")
	return nil
}

func firstJSONString(raw map[string]json.RawMessage, names ...string) string {
	for _, name := range names {
		v, ok := raw[name]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(v, &s); err == nil {
			return s
		}
	}
	return ""
}

func firstJSONFloat(raw map[string]json.RawMessage, names ...string) float64 {
	for _, name := range names {
		v, ok := raw[name]
		if !ok {
			continue
		}
		var f float64
		if err := json.Unmarshal(v, &f); err == nil {
			return f
		}
	}
	return 0
}

// Score sends a GET to <url>/history and scores only history rows for ip.
func (s *RspamdSource) Score(ctx context.Context, ip string) (int, error) {
	endpoint, err := s.historyEndpoint()
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	if tok := s.resolveToken(); tok != "" {
		req.Header.Set("Password", tok)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("rspamd: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("rspamd HTTP %d", resp.StatusCode)
	}
	rows, err := decodeRspamdHistory(resp.Body)
	if err != nil {
		return 0, fmt.Errorf("rspamd decode: %w", err)
	}
	return scoreRspamdHistory(rows, ip, time.Now()), nil
}

func (s *RspamdSource) historyEndpoint() (string, error) {
	u, err := url.Parse(s.url)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("rspamd URL must include scheme and host")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/history"
	u.RawQuery = ""
	return u.String(), nil
}

// decodeRspamdHistory reads the rows one at a time, because a row lists every
// symbol of a message and the default 200 rows can take many megabytes.
func decodeRspamdHistory(r io.Reader) ([]rspamdHistoryRow, error) {
	limited := &io.LimitedReader{R: r, N: rspamdMaxHistoryBytes + 1}
	dec := json.NewDecoder(limited)
	rows, err := decodeRspamdRows(dec)
	if err == nil {
		// Check through EOF even if the decoder stopped at a valid prefix.
		if _, tailErr := dec.Token(); tailErr != io.EOF {
			if tailErr == nil {
				return nil, fmt.Errorf("multiple history values")
			}
			err = tailErr
		}
	}
	if limited.N <= 0 {
		return nil, fmt.Errorf("history is larger than %d bytes", rspamdMaxHistoryBytes)
	}
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func decodeRspamdRows(dec *json.Decoder) ([]rspamdHistoryRow, error) {
	start, err := dec.Token()
	if err != nil || start == nil {
		return nil, err
	}
	switch start {
	case json.Delim('['):
		return appendRspamdRows(nil, dec)
	case json.Delim('{'):
	default:
		return nil, fmt.Errorf("history is neither a list nor an object")
	}
	// Keep the last value of each field, as decoding into a struct
	// would. The shared slice charges even superseded rows to the limit.
	var rows []rspamdHistoryRow
	var groups [3][]rspamdHistoryRow
	for dec.More() {
		key, keyErr := dec.Token()
		if keyErr != nil {
			return nil, keyErr
		}
		name, _ := key.(string)
		field := slices.IndexFunc([]string{"rows", "history", "data"}, func(s string) bool {
			return strings.EqualFold(name, s)
		})
		if field < 0 {
			var skipped json.RawMessage
			if err = dec.Decode(&skipped); err != nil {
				return nil, err
			}
			continue
		}
		list, listErr := dec.Token()
		if listErr != nil {
			return nil, listErr
		}
		if list == nil {
			groups[field] = nil
			continue
		}
		if list != json.Delim('[') {
			return nil, fmt.Errorf("history field %q is not a list", name)
		}
		startRow := len(rows)
		if rows, err = appendRspamdRows(rows, dec); err != nil {
			return nil, err
		}
		groups[field] = rows[startRow:]
	}
	if _, err = dec.Token(); err != nil {
		return nil, err
	}
	for _, group := range groups {
		if len(group) == len(rows) {
			return group, nil
		}
	}
	return slices.Concat(groups[:]...), nil
}

// appendRspamdRows reads the rest of a list whose opening bracket is consumed.
func appendRspamdRows(rows []rspamdHistoryRow, dec *json.Decoder) ([]rspamdHistoryRow, error) {
	for dec.More() {
		var row rspamdHistoryRow
		if err := dec.Decode(&row); err != nil {
			return nil, err
		}
		if len(rows) == rspamdMaxHistoryRows {
			return nil, fmt.Errorf("history has more than %d rows", rspamdMaxHistoryRows)
		}
		rows = append(rows, row)
	}
	_, err := dec.Token()
	return rows, err
}

// scoreRspamdHistory converts an IP's history rows into a 0..100
// confidence that the IP is a spam source. The score is the recency-
// weighted proportion of definitive spam verdicts among classifiable
// delivered/spam verdicts, smoothed by spamscore.PriorMass. Delivered ham
// therefore dilutes the score toward 0 instead of accumulating it: a
// correspondent MTA that sends mostly legitimate mail stays near 0 no
// matter how much it sends, while an IP whose recent traffic is
// predominantly rejected climbs toward 100.
func scoreRspamdHistory(rows []rspamdHistoryRow, ip string, now time.Time) int {
	want := normalizeIP(ip)
	var spamMass, totalMass float64
	for _, row := range rows {
		if normalizeIP(row.IP) != want {
			continue
		}
		spamWeight, counts := rspamdActionSignal(row.Action)
		if !counts {
			continue
		}
		recency := rspamdRecencyFactor(row.UnixTime, now)
		spamMass += spamWeight * recency
		totalMass += recency
	}
	return spamscore.Score(spamMass, totalMass)
}

// rspamdActionSignal maps an rspamd action onto per-message spam mass
// in [0,1] and reports whether the row is classifiable as ham or spam.
// "no action" is delivered ham; greylist and soft reject are tempfail
// flow control that fires on first contact from every unknown sender
// and on rate limits, so they are neutral instead of ham. Genuinely
// spammy retries earn reject, quarantine, discard, add-header, or
// rewrite-subject rows, which do count. The numeric rspamd score is
// ignored on purpose: the action already is rspamd's calibrated
// thresholding of that score.
func rspamdActionSignal(action string) (float64, bool) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "reject", "discard", "quarantine", "spam":
		return 1.0, true
	case "add header", "rewrite subject", "probable spam":
		return 0.7, true
	case "no action", "clean":
		return 0, true
	default:
		return 0, false
	}
}

// rspamdRecencyFactor halves a row's weight per spamscore.HalfLife, so
// the score tracks recent behaviour; rspamd's rolling history can span
// months on quiet servers. Rows without a parseable unix_time count at full weight rather than
// being dropped: rspamd's rolling history is bounded, so undated rows
// are treated as current.
func rspamdRecencyFactor(unixTime float64, now time.Time) float64 {
	if unixTime <= 0 {
		return 1
	}
	return spamscore.Recency(now.Sub(time.Unix(int64(unixTime), 0)))
}

func normalizeIP(ip string) string {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	return parsed.String()
}
