package central

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
)

// Errors a fetch or pull returns besides the centralproto categories.
var (
	ErrUnauthorized = errors.New("central: node refused")
	ErrBadStatus    = errors.New("central: unexpected status")
	ErrTooLarge     = errors.New("central: response too large")
	// ErrOlderSnapshot is a snapshot below the version of the unexpired held
	// list, which stays.
	ErrOlderSnapshot = errors.New("central: snapshot older than the held list")
	// ErrClockSkew is a refusal whose Date shows the node's clock outside
	// the window the service accepts envelope timestamps in.
	ErrClockSkew = fmt.Errorf("%w: clock skew", ErrUnauthorized)
)

// Request timeouts; tests lower them.
var (
	headerTimeout    = 30 * time.Second
	discoveryTimeout = 30 * time.Second
	listTimeout      = 10 * time.Minute
)

// The service refuses an envelope timestamp more than envelopeBehind behind
// its clock or more than envelopeAhead ahead of it. Date has 1 s resolution.
const (
	envelopeBehind = 5 * time.Minute
	envelopeAhead  = 30 * time.Second
	dateResolution = time.Second
)

// refused is the error for a 401 the node saw at now. It names clock skew
// only when the answer's Date proves it.
func refused(h http.Header, now time.Time) error {
	dates := h.Values("Date")
	if len(dates) != 1 {
		return ErrUnauthorized
	}
	at, err := http.ParseTime(dates[0])
	if err != nil {
		return ErrUnauthorized
	}
	offset := now.Sub(at)
	var direction string
	switch {
	case offset > envelopeAhead+dateResolution:
		direction = "ahead of"
	case offset < -(envelopeBehind + dateResolution):
		direction = "behind"
	default:
		return ErrUnauthorized
	}
	// Sub saturates for dates centuries apart. Report the readings themselves
	// when the duration cannot distinguish the true offset from its limit.
	if offset.Abs() == math.MaxInt64 {
		return fmt.Errorf("%w: node clock %s %s the response Date %s", ErrClockSkew,
			now.UTC().Format(time.RFC3339), direction, at.UTC().Format(time.RFC3339))
	}
	return fmt.Errorf("%w: node clock %s %s the response Date", ErrClockSkew, offset.Abs(), direction)
}

// response is a fetched answer with its body read up to a limit.
type response struct {
	status int
	header http.Header
	body   []byte
}

// do reads at most limit+1 decoded bytes from a successful response.
func (c *Client) do(req *http.Request, limit int64) (response, error) {
	hc := *c.cfg.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return response{status: resp.StatusCode, header: resp.Header}, nil
	}
	var reader io.Reader = resp.Body
	// The default transport removes this header when it decodes gzip itself.
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		zr, gzipErr := gzip.NewReader(reader)
		if gzipErr != nil {
			return response{}, gzipErr
		}
		defer func() { _ = zr.Close() }()
		reader = zr
	}
	body, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return response{}, err
	}
	return response{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// refreshDiscovery fetches the discovery document and applies it: root
// revocations first, even from a refused document, then the document itself
// when it is later than the one held.
func (c *Client) refreshDiscovery(ctx context.Context) error {
	err := c.fetchDiscovery(ctx)
	return errors.Join(err, c.save())
}

func (c *Client) fetchDiscovery(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.DiscoveryURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req, centralproto.MaxDiscoveryBytes)
	if err != nil {
		return fmt.Errorf("central: fetch discovery: %w", err)
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("%w: discovery answered %d", ErrBadStatus, resp.status)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	d, revoked, openErr := centralproto.OpenDiscovery(resp.body, c.trust)
	if c.revoke(revoked) {
		c.reopenHeldDiscovery()
		c.recheck()
	}
	if openErr != nil {
		return fmt.Errorf("central: discovery refused: %w", openErr)
	}
	if c.discovery == nil || d.IssuedAt.After(c.discovery.IssuedAt) {
		c.discovery, c.discoveryRaw = d, resp.body
		c.dirty[keyDiscovery] = true
		c.setRevokedKeys()
		c.recheck()
	}
	return nil
}

// reopenHeldDiscovery reselects the verifying signature under current trust.
// The caller holds c.mu.
func (c *Client) reopenHeldDiscovery() {
	if c.discoveryRaw == nil {
		return
	}
	d, _, err := centralproto.OpenDiscovery(c.discoveryRaw, c.trust)
	c.discovery = d
	if err != nil {
		c.discoveryRaw = nil
		c.dirty[keyDiscovery] = true
		c.setRevokedKeys()
	}
}
