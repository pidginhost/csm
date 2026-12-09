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
	"github.com/pidginhost/csm/internal/store"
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

	// cycleMu makes Cycle the only writer: the fields below, and writes to the
	// ones above, happen under it, so the writer may read them without mu.
	cycleMu sync.Mutex
	backoff time.Duration
	// nextPull is when the list is next due, set by a successful pull.
	nextPull time.Time
	// dirty keys stay pending until their entire transition reaches the store.
	dirty map[string]bool
	// Entry changes pending with the list key: replaceEntries rewrites every
	// held entry, otherwise changedEntries names the keys to rewrite.
	replaceEntries bool
	changedEntries map[string]bool
}

// New validates cfg and loads the held state. A held discovery document or
// list that no longer verifies under the configured roots is dropped.
func New(cfg Config) (*Client, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}
	if cfg.HTTP == nil {
		// No overall timeout: each request carries its own deadline, and a
		// full list on a slow link takes minutes.
		transport := http.DefaultTransport
		if tr, ok := transport.(*http.Transport); ok {
			clone := tr.Clone()
			if clone.ResponseHeaderTimeout <= 0 || clone.ResponseHeaderTimeout > headerTimeout {
				clone.ResponseHeaderTimeout = headerTimeout
			}
			transport = clone
		}
		cfg.HTTP = &http.Client{Transport: transport}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	cfg.Roots.Primary = slices.Clone(cfg.Roots.Primary)
	cfg.Roots.Recovery = slices.Clone(cfg.Roots.Recovery)
	cfg.NodeKey = slices.Clone(cfg.NodeKey)
	c := &Client{
		cfg:            cfg,
		dirty:          make(map[string]bool),
		changedEntries: make(map[string]bool),
		trust:          centralproto.Trust{Roots: cfg.Roots, RevokedRoots: map[string]bool{}},
	}

	raw, err := cfg.Store.CentralState(keyRevokedRoots)
	if err != nil {
		return nil, fmt.Errorf("central: read revoked roots: %w", err)
	}
	if raw != nil {
		var ids []string
		if jerr := json.Unmarshal(raw, &ids); jerr != nil {
			return nil, fmt.Errorf("central: revoked roots are unreadable: %w", jerr)
		}
		if ids == nil {
			return nil, errors.New("central: missing stored revocation array")
		}
		for _, id := range ids {
			if !validID(id, "ed25519-", 16) {
				return nil, errors.New("central: invalid stored root id")
			}
			c.trust.RevokedRoots[id] = true
		}
	}
	if id := centralproto.KeyID(cfg.Roots.Recovery); c.trust.RevokedRoots[id] {
		return nil, fmt.Errorf("central: the configured recovery root %s is revoked", id)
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
			c.dirty[keyDiscovery] = true
		}
	}

	raw, err = cfg.Store.CentralState(keyList)
	if err != nil {
		return nil, fmt.Errorf("central: read list: %w", err)
	}
	if raw != nil {
		entries, err := cfg.Store.CentralEntries()
		if err != nil {
			return nil, fmt.Errorf("central: read list entries: %w", err)
		}
		var ok bool
		if c.list, ok = centralproto.RestoreList(raw, entries); !ok {
			c.listReplaced()
		}
	}
	c.recheck()
	// Keep enforcing the loaded revocations if storage is unavailable. The
	// next refresh retries all pending changes, including deletions.
	_ = c.save()
	return c, nil
}

func validate(cfg Config) error {
	switch {
	case cfg.Store == nil:
		return errors.New("central: no state store")
	case !validID(cfg.NodeID, "n_", 24) || !validID(cfg.KeyID, "k_", 24):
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

func validID(id, prefix string, digits int) bool {
	suffix, ok := strings.CutPrefix(id, prefix)
	return ok && len(suffix) == digits && strings.Trim(suffix, "0123456789abcdef") == ""
}

func (c *Client) revoke(ids []string) bool {
	changed := false
	for _, id := range ids {
		if !c.trust.RevokedRoots[id] {
			c.trust.RevokedRoots[id] = true
			c.dirty[keyRevokedRoots] = true
			changed = true
		}
	}
	return changed
}

// save is called by the sole writer after publishing a transition in memory.
// Readers can keep using that state while the store commits or retries it.
func (c *Client) save() error {
	if len(c.dirty) == 0 {
		return nil
	}
	u := store.CentralUpdate{Keys: make(map[string][]byte, len(c.dirty))}
	for key := range c.dirty {
		var raw []byte
		var err error
		switch key {
		case keyDiscovery:
			raw = c.discoveryRaw
		case keyList:
			if c.list != nil {
				raw, err = c.list.StoredMeta()
			}
			if err == nil {
				err = c.entryUpdate(&u)
			}
		case keyRevokedRoots:
			// New refuses a null: store an empty set as an empty array.
			raw, err = json.Marshal(append([]string{}, slices.Sorted(maps.Keys(c.trust.RevokedRoots))...))
		}
		if err != nil {
			return fmt.Errorf("central: encode %s: %w", key, err)
		}
		u.Keys[key] = raw
	}
	if err := c.cfg.Store.UpdateCentralState(u); err != nil {
		return fmt.Errorf("central: save state: %w", err)
	}
	clear(c.dirty)
	c.replaceEntries = false
	clear(c.changedEntries)
	return nil
}

// listReplaced marks the held list and all its entries for the next save.
func (c *Client) listReplaced() {
	c.dirty[keyList] = true
	c.replaceEntries = true
	clear(c.changedEntries)
}

// diffApplied marks the held list and the entries d touched for the next save.
func (c *Client) diffApplied(d *centralproto.Diff) {
	c.dirty[keyList] = true
	if c.replaceEntries {
		return
	}
	for _, k := range d.Removed {
		c.changedEntries[k] = true
	}
	for _, group := range [][]centralproto.Entry{d.Changed, d.Added} {
		for _, e := range group {
			c.changedEntries[e.Key] = true
		}
	}
}

// entryUpdate adds the pending entry changes to u, each as it is held now.
func (c *Client) entryUpdate(u *store.CentralUpdate) error {
	var held map[string]centralproto.Entry
	if c.list != nil {
		held = c.list.Entries
	}
	keys := maps.Keys(c.changedEntries)
	if c.replaceEntries {
		u.ReplaceEntries = true
		keys = maps.Keys(held)
	}
	u.PutEntries = map[string][]byte{}
	for k := range keys {
		e, ok := held[k]
		if !ok {
			u.DelEntries = append(u.DelEntries, k)
			continue
		}
		raw, err := centralproto.StoredEntry(e)
		if err != nil {
			return err
		}
		u.PutEntries[k] = raw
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
func (c *Client) recheck() {
	if c.list == nil {
		return
	}
	for _, f := range c.list.Files {
		if !c.trust.RootTrusted(f.RootKeyID) || !validID(f.SigningKeyID, "ed25519-", 16) || c.trust.RevokedKeys[f.SigningKeyID] {
			c.list = nil
			c.listReplaced()
			return
		}
	}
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
