// Package central is the node client of the central protocol, format 2: it
// fetches the discovery document, pulls signed lists and answers whether the
// node acts on an address. docs/src/protocol-v2.md is the spec.
package central

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
	"github.com/pidginhost/csm/internal/reporting"
)

// Config is what a Client needs. HTTP and Now are optional.
type Config struct {
	DiscoveryURL  string
	Roots         centralproto.Roots
	NodeID, KeyID string
	NodeKey       ed25519.PrivateKey
	HTTP          *http.Client
	Store         Store
	Now           func() time.Time
}

// Client holds the node's central trust, discovery document and list.
type Client struct {
	cfg Config

	mu           sync.RWMutex
	trust        centralproto.Trust
	discovery    *centralproto.Discovery
	discoveryRaw []byte
	list         *centralproto.List

	// backoff is owned by the one loop that calls Cycle.
	backoff time.Duration
}

// New validates cfg and loads the held state. A held discovery document or
// list that no longer verifies under the configured roots is dropped.
func New(cfg Config) (*Client, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &Client{cfg: cfg, trust: centralproto.Trust{Roots: cfg.Roots, RevokedRoots: map[string]bool{}}}

	raw, err := cfg.Store.CentralState(keyRevokedRoots)
	if err != nil {
		return nil, fmt.Errorf("central: read revoked roots: %w", err)
	}
	if raw != nil {
		var ids []string
		if jerr := json.Unmarshal(raw, &ids); jerr != nil {
			return nil, fmt.Errorf("central: revoked roots are unreadable: %w", jerr)
		}
		for _, id := range ids {
			c.trust.RevokedRoots[id] = true
		}
	}

	raw, err = cfg.Store.CentralState(keyDiscovery)
	if err != nil {
		return nil, fmt.Errorf("central: read discovery: %w", err)
	}
	if raw != nil {
		d, revoked, openErr := centralproto.OpenDiscovery(raw, c.trust)
		c.revoke(revoked)
		if openErr == nil {
			c.discovery, c.discoveryRaw = d, raw
			c.setRevokedKeys()
		} else {
			// Dropping again at the next start is harmless, so a failed save
			// is not fatal.
			_ = cfg.Store.PutCentralState(keyDiscovery, nil)
		}
	}

	raw, err = cfg.Store.CentralState(keyList)
	if err != nil {
		return nil, fmt.Errorf("central: read list: %w", err)
	}
	if raw != nil {
		var l centralproto.List
		if json.Unmarshal(raw, &l) == nil && l.Entries != nil && len(l.Files) > 0 {
			c.list = &l
		} else {
			_ = cfg.Store.PutCentralState(keyList, nil)
		}
	}
	_ = c.saveRevokedRoots()
	_ = c.recheck()
	return c, nil
}

func validate(cfg Config) error {
	switch {
	case cfg.Store == nil:
		return errors.New("central: no state store")
	case cfg.NodeID == "" || cfg.KeyID == "":
		return errors.New("central: node is not enrolled")
	case len(cfg.NodeKey) != ed25519.PrivateKeySize:
		return errors.New("central: node key is not an Ed25519 private key")
	case len(cfg.Roots.Primary) != ed25519.PublicKeySize || len(cfg.Roots.Recovery) != ed25519.PublicKeySize:
		return errors.New("central: roots are not Ed25519 public keys")
	case cfg.Roots.Primary.Equal(cfg.Roots.Recovery):
		return errors.New("central: primary and recovery roots are the same key")
	case cfg.DiscoveryURL == "":
		return errors.New("central: no discovery URL")
	}
	return reporting.ValidateTargetURL(cfg.DiscoveryURL)
}

// revoke applies revoked root ids in memory; the caller holds c.mu or owns c.
func (c *Client) revoke(ids []string) {
	for _, id := range ids {
		c.trust.RevokedRoots[id] = true
	}
}

// saveRevokedRoots writes the revoked root ids when they differ from the
// store, so a failed save is retried at the next call.
func (c *Client) saveRevokedRoots() error {
	ids := slices.Sorted(maps.Keys(c.trust.RevokedRoots))
	if len(ids) == 0 {
		return nil
	}
	want, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	have, err := c.cfg.Store.CentralState(keyRevokedRoots)
	if err != nil {
		return fmt.Errorf("central: read revoked roots: %w", err)
	}
	if string(have) == string(want) {
		return nil
	}
	if err := c.cfg.Store.PutCentralState(keyRevokedRoots, want); err != nil {
		return fmt.Errorf("central: save revoked roots: %w", err)
	}
	return nil
}

func (c *Client) setRevokedKeys() {
	c.trust.RevokedKeys = map[string]bool{}
	if c.discovery != nil {
		for _, id := range c.discovery.RevokedKeys {
			c.trust.RevokedKeys[id] = true
		}
	}
}

// recheck drops the held list when a file in it was accepted through a root
// that is no longer trusted or a signing key that is now revoked. The caller
// holds c.mu or owns c.
func (c *Client) recheck() error {
	if c.list == nil {
		return nil
	}
	for _, f := range c.list.Files {
		if !c.trust.RootTrusted(f.RootKeyID) || c.trust.RevokedKeys[f.SigningKeyID] {
			c.list = nil
			if err := c.cfg.Store.PutCentralState(keyList, nil); err != nil {
				return fmt.Errorf("central: drop list: %w", err)
			}
			return nil
		}
	}
	return nil
}

// Status reports whether the node acts on central data now.
func (c *Client) Status() Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.statusLocked(c.cfg.Now())
}

// Lookup returns the held entry for ip while the node acts on central data,
// and only an entry the node acts on.
func (c *Client) Lookup(ip string) (centralproto.Entry, bool) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return centralproto.Entry{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.statusLocked(c.cfg.Now()).Acting {
		return centralproto.Entry{}, false
	}
	e, ok := c.list.Entries[parsed.String()]
	if !ok || !e.Acted() {
		return centralproto.Entry{}, false
	}
	e.Classes = slices.Clone(e.Classes)
	return e, true
}
