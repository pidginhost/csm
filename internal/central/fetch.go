package central

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/pidginhost/csm/internal/centralproto"
)

// Errors a fetch or pull returns besides the centralproto categories.
var (
	ErrUnauthorized = errors.New("central: node refused")
	ErrBadStatus    = errors.New("central: unexpected status")
	ErrTooLarge     = errors.New("central: response too large")
)

// response is a fetched answer with its body read up to a limit.
type response struct {
	status int
	header http.Header
	body   []byte
}

// do sends req without following redirects and reads at most limit bytes of
// the body, so a body longer than limit comes back as limit+1 bytes.
func (c *Client) do(req *http.Request, limit int64) (response, error) {
	hc := *c.cfg.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return response{}, err
	}
	return response{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// refreshDiscovery fetches the discovery document and applies it: root
// revocations first, even from a refused document, then the document itself
// when it is later than the one held.
func (c *Client) refreshDiscovery(ctx context.Context) error {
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
	var errs []error
	fresh := false
	for _, id := range revoked {
		if !c.trust.RevokedRoots[id] {
			c.trust.RevokedRoots[id] = true
			fresh = true
		}
	}
	// Runs every refresh, so a save that failed earlier is retried.
	if err := c.saveRevokedRoots(); err != nil {
		errs = append(errs, err)
	}
	if fresh {
		errs = append(errs, c.reopenHeldDiscovery(), c.recheck())
	}
	if openErr != nil {
		errs = append(errs, fmt.Errorf("central: discovery refused: %w", openErr))
		return errors.Join(errs...)
	}
	if c.discovery == nil || d.IssuedAt.After(c.discovery.IssuedAt) {
		c.discovery, c.discoveryRaw = d, resp.body
		c.setRevokedKeys()
		if err := c.cfg.Store.PutCentralState(keyDiscovery, resp.body); err != nil {
			errs = append(errs, fmt.Errorf("central: save discovery: %w", err))
		}
		errs = append(errs, c.recheck())
	}
	return errors.Join(errs...)
}

// reopenHeldDiscovery drops the held document when it no longer verifies
// under the current trust. The caller holds c.mu.
func (c *Client) reopenHeldDiscovery() error {
	if c.discoveryRaw == nil {
		return nil
	}
	if _, _, err := centralproto.OpenDiscovery(c.discoveryRaw, c.trust); err == nil {
		return nil
	}
	c.discovery, c.discoveryRaw = nil, nil
	c.setRevokedKeys()
	if err := c.cfg.Store.PutCentralState(keyDiscovery, nil); err != nil {
		return fmt.Errorf("central: drop discovery: %w", err)
	}
	return nil
}
