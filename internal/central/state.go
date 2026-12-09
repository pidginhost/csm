package central

import (
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
	"github.com/pidginhost/csm/internal/store"
)

// Store keeps the client's state between restarts. *store.DB satisfies it.
type Store interface {
	CentralState(key string) ([]byte, error)
	CentralEntries() (map[string][]byte, error)
	// UpdateCentralState atomically applies the update.
	UpdateCentralState(u store.CentralUpdate) error
}

// The keys the client keeps in its Store.
const (
	keyRevokedRoots = "revoked_roots"
	keyDiscovery    = "discovery"
	keyList         = "list"
)

// Reason says why a node does not act on central data.
type Reason string

// The reasons, in the order Status checks them.
const (
	ReasonNone               Reason = ""
	ReasonNoDiscovery        Reason = "no_discovery"
	ReasonDiscoveryExpired   Reason = "discovery_expired"
	ReasonDiscoveryMinReader Reason = "discovery_min_reader"
	ReasonNoFormat           Reason = "no_supported_format"
	ReasonNoList             Reason = "no_list"
	ReasonListExpired        Reason = "list_expired"
	ReasonListMinReader      Reason = "list_min_reader"
)

// Status is whether the node acts on central data and why not.
type Status struct {
	Acting      bool
	Reason      Reason
	ListVersion int64
	// Until is the earliest held expires_at still after now, or zero.
	Until time.Time
}

// listFormat is the only format this reader implements.
const listFormat = 2

// format returns the discovery entry for the format this reader implements.
func format(d *centralproto.Discovery) (centralproto.Format, bool) {
	for _, f := range d.Formats {
		if f.Format == listFormat {
			return f, true
		}
	}
	return centralproto.Format{}, false
}

// statusLocked evaluates the acting rule; the caller holds c.mu.
func (c *Client) statusLocked(now time.Time) Status {
	var s Status
	if c.list != nil {
		s.ListVersion = c.list.Version
	}
	d, l := c.discovery, c.list
	switch {
	case d == nil:
		s.Reason = ReasonNoDiscovery
	case !now.Before(d.ExpiresAt):
		s.Reason = ReasonDiscoveryExpired
	case d.MinReader > centralproto.ReaderLevel:
		s.Reason = ReasonDiscoveryMinReader
	case !hasFormat(d):
		s.Reason = ReasonNoFormat
	case l == nil:
		s.Reason = ReasonNoList
	case !now.Before(l.ExpiresAt):
		s.Reason = ReasonListExpired
	case l.MinReader > centralproto.ReaderLevel:
		s.Reason = ReasonListMinReader
	default:
		s.Acting = true
	}
	var expiries []time.Time
	if d != nil {
		expiries = append(expiries, d.ExpiresAt)
	}
	if l != nil {
		expiries = append(expiries, l.ExpiresAt)
	}
	for _, t := range expiries {
		if t.After(now) && (s.Until.IsZero() || t.Before(s.Until)) {
			s.Until = t
		}
	}
	return s
}

func hasFormat(d *centralproto.Discovery) bool {
	_, ok := format(d)
	return ok
}
