package central

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
	"github.com/pidginhost/csm/internal/reporting"
)

// maxListBytes caps a list body after decompression. Tests lower it.
var maxListBytes int64 = centralproto.MaxListBytes

// pull fetches the list once and applies it. A diff that does not apply, or
// one with no list to apply to, is followed at once by a pull without since,
// which always answers a snapshot. retryAfter is what a 429 or 503 asked for.
func (c *Client) pull(ctx context.Context) (retryAfter time.Duration, err error) {
	retryAfter, repull, err := c.pullOnce(ctx, true)
	if repull {
		retryAfter, _, err = c.pullOnce(ctx, false)
	}
	return retryAfter, errors.Join(err, c.save())
}

func (c *Client) pullOnce(ctx context.Context, withSince bool) (time.Duration, bool, error) {
	d, held, now := c.discovery, c.list, c.cfg.Now()
	trust := c.trust
	if d == nil {
		return 0, false, errors.New("central: no discovery document to pull from")
	}
	f, ok := format(d)
	if !ok {
		return 0, false, errors.New("central: discovery lists no supported format")
	}

	u, err := url.Parse(f.ListURL)
	if err != nil {
		return 0, false, reporting.ErrInsecureURL
	}
	if err = reporting.ValidateTargetURL(f.ListURL); err != nil {
		return 0, false, err
	}
	q := u.Query()
	q.Del("since")
	conditional := withSince && held != nil && held.Version > 0 && now.Before(held.ExpiresAt)
	if conditional {
		q.Set("since", strconv.FormatInt(held.Version, 10))
	}
	u.RawQuery = q.Encode()
	// The deadline also bounds the body read inside do.
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	req, err := c.signedGet(ctx, u, now)
	if err != nil {
		return 0, false, err
	}
	resp, err := c.do(req, maxListBytes)
	if err != nil {
		return 0, false, fmt.Errorf("central: pull list: %w", err)
	}
	if int64(len(resp.body)) > maxListBytes {
		return 0, false, ErrTooLarge
	}
	now = c.cfg.Now()
	switch resp.status {
	case http.StatusOK:
	case http.StatusNotModified:
		if !conditional {
			return 0, false, fmt.Errorf("%w: 304 on snapshot request", ErrBadStatus)
		}
		return 0, false, nil
	case http.StatusUnauthorized:
		return 0, false, refused(resp.header, now)
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return reporting.RetryAfter(resp.header, now), false, fmt.Errorf("%w: list answered %d", ErrBadStatus, resp.status)
	default:
		return 0, false, fmt.Errorf("%w: list answered %d", ErrBadStatus, resp.status)
	}

	list, diff, err := centralproto.OpenList(resp.body, []string{centralproto.TypeDiff, centralproto.TypeSnapshot}, trust, now)
	if err != nil {
		return 0, withSince && errors.Is(err, centralproto.ErrMalformedDiff), fmt.Errorf("central: list refused: %w", err)
	}
	if diff != nil {
		if !conditional {
			return 0, withSince, fmt.Errorf("central: diff on snapshot request: %w", centralproto.ErrVersionGap)
		}
		next, err := held.Apply(diff)
		if err != nil {
			return 0, withSince, fmt.Errorf("central: diff refused: %w", err)
		}
		list = next
	}
	if held != nil && c.cfg.Now().Before(held.ExpiresAt) && list.Version < held.Version {
		return 0, false, fmt.Errorf("%w: version %d, held %d", ErrOlderSnapshot, list.Version, held.Version)
	}
	c.mu.Lock()
	c.list = list
	if diff != nil {
		c.diffApplied(diff)
	} else {
		c.listReplaced()
	}
	c.mu.Unlock()
	return 0, false, nil
}

// envelopeFor builds the envelope v2 fields of a GET of u.
func envelopeFor(u *url.URL, nodeID, keyID string, now time.Time) (centralproto.Envelope, error) {
	nonce, err := reporting.NewNonce()
	if err != nil {
		return centralproto.Envelope{}, err
	}
	sum := sha256.Sum256(nil)
	return centralproto.Envelope{
		Host:      strings.ToLower(u.Hostname()),
		NodeID:    nodeID,
		KeyID:     keyID,
		Method:    http.MethodGet,
		Path:      reporting.RequestPath(u),
		BodyHash:  sum[:],
		Nonce:     nonce,
		Timestamp: now.Unix(),
	}, nil
}

// signedGet builds a GET of u carrying an envelope v2 signature.
func (c *Client) signedGet(ctx context.Context, u *url.URL, now time.Time) (*http.Request, error) {
	e, err := envelopeFor(u, c.cfg.NodeID, c.cfg.KeyID, now)
	if err != nil {
		return nil, err
	}
	sig, err := e.Sign(c.cfg.NodeKey)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-CSM-Node", e.NodeID)
	req.Header.Set("X-CSM-Key", e.KeyID)
	req.Header.Set("X-CSM-Timestamp", strconv.FormatInt(e.Timestamp, 10))
	req.Header.Set("X-CSM-Nonce", e.Nonce)
	req.Header.Set("X-CSM-Signature", "ed25519="+hex.EncodeToString(sig))
	return req, nil
}
