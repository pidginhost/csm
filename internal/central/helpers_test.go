package central

import (
	"crypto/ed25519"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
	cpt "github.com/pidginhost/csm/internal/centralproto/centralprototest"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func pub(label string) ed25519.PublicKey { return cpt.Key(label).Public().(ed25519.PublicKey) }

func id(label string) string { return centralproto.KeyID(pub(label)) }

func roots(primary, recovery string) centralproto.Roots {
	return centralproto.Roots{Primary: pub(primary), Recovery: pub(recovery)}
}

// clock is a settable Now.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock(at time.Time) *clock { return &clock{now: at} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) set(at time.Time) {
	c.mu.Lock()
	c.now = at
	c.mu.Unlock()
}

// discoveryPayload is a fresh discovery document issued at issued, listing
// format 2 at listURL.
func discoveryPayload(issued time.Time, listURL string) map[string]any {
	return map[string]any{
		"issued_at":     issued.Format(cpt.TimeLayout),
		"expires_at":    issued.Add(14 * 24 * time.Hour).Format(cpt.TimeLayout),
		"min_reader":    1,
		"pull_interval": 3600,
		"formats": []any{map[string]any{
			"format": 2, "status": "current", "list_url": listURL,
			"report_url": "https://rep.pidginhost.net/v2/report",
		}},
		"signing_certs":    []any{},
		"revoked_keys":     []any{},
		"root_revocations": []any{},
	}
}

func discoveryFile(payload map[string]any, signers ...string) []byte {
	var sigs []cpt.Sig
	for _, s := range signers {
		sigs = append(sigs, cpt.Sig{Key: cpt.Key(s), Typ: centralproto.TypeDiscovery})
	}
	return cpt.File(payload, sigs...)
}

func revocationOfRootA() json.RawMessage {
	return cpt.Revocation(cpt.Key("root-b"), id("root-a"), t0)
}

func entry(key string, classes ...string) map[string]any {
	e := map[string]any{"key": key, "score": 80, "last_seen": t0.Format(cpt.TimeLayout)}
	if classes != nil {
		e["classes"] = classes
	}
	return e
}

func opaqueEntry(key string) map[string]any {
	return map[string]any{"key": key, "requires": []string{"future"}}
}

// listFile signs a list payload with signing under a root certificate valid
// for a year from t0.
func listFile(payload map[string]any, typ, root, signing string) []byte {
	cert := json.RawMessage(cpt.Cert(cpt.Key(root), pub(signing), t0.Add(-time.Hour), t0.Add(365*24*time.Hour)))
	return cpt.File(payload, cpt.Sig{Key: cpt.Key(signing), Typ: typ, Header: map[string]any{"csm_cert": cert}})
}

func snapshotPayload(version int, issued time.Time, entries ...any) map[string]any {
	if entries == nil {
		entries = []any{}
	}
	return map[string]any{
		"format": 2, "min_reader": 1, "version": version,
		"issued_at":  issued.Format(cpt.TimeLayout),
		"expires_at": issued.Add(48 * time.Hour).Format(cpt.TimeLayout),
		"entries":    entries,
	}
}

func diffPayload(from, to int, issued time.Time, added []any, removed []string) map[string]any {
	if added == nil {
		added = []any{}
	}
	if removed == nil {
		removed = []string{}
	}
	return map[string]any{
		"format": 2, "min_reader": 1, "from_version": from, "to_version": to,
		"issued_at":  issued.Format(cpt.TimeLayout),
		"expires_at": issued.Add(48 * time.Hour).Format(cpt.TimeLayout),
		"added":      added, "changed": []any{}, "removed": removed,
	}
}

// heldList opens a snapshot signed by sig-1 under root-a and returns the
// JSON the client keeps under "list".
func heldList(t *testing.T, payload map[string]any) []byte {
	t.Helper()
	trust := centralproto.Trust{Roots: roots("root-a", "root-b")}
	l, _, err := centralproto.OpenList(listFile(payload, centralproto.TypeSnapshot, "root-a", "sig-1"),
		[]string{centralproto.TypeSnapshot}, trust, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var nodeKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

func testConfig(st Store, clk *clock, discoveryURL string) Config {
	return Config{
		DiscoveryURL: discoveryURL,
		Roots:        roots("root-a", "root-b"),
		NodeID:       "n_000000000000000000000001",
		KeyID:        "k_000000000000000000000001",
		NodeKey:      nodeKey,
		Store:        st,
		Now:          clk.Now,
	}
}

func mustNew(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
