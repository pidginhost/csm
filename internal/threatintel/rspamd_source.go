package threatintel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/remotedata"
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
	remotedata.Plain(req)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("rspamd: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("rspamd HTTP %d", resp.StatusCode)
	}
	score, err := remotedata.RspamdScore(ctx, ip, resp.Body)
	if err != nil {
		return 0, fmt.Errorf("rspamd history: %w", err)
	}
	return score, nil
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
