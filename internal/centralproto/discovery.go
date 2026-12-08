package centralproto

import (
	"encoding/json"
	"maps"
	"time"
)

// ReaderLevel is the spec level this reader implements: format 2, the five
// level 1 classes and no requires features.
const ReaderLevel int64 = 1

// MaxDiscoveryBytes is the largest discovery document a reader accepts.
const MaxDiscoveryBytes = 1 << 20

const maxRootRevocations = 4

// Format is one item of a discovery document's formats.
type Format struct {
	Format    int64
	Status    string
	ListURL   string
	ReportURL string
	// EndOfSupport is zero when absent or null.
	EndOfSupport time.Time
}

// Discovery is an accepted discovery document.
type Discovery struct {
	IssuedAt, ExpiresAt     time.Time
	MinReader, PullInterval int64
	Formats                 []Format
	RevokedKeys             []string
	// Root names the root the document was accepted through.
	Root Provenance
}

// Acting reports whether a node may act on central data under d at now.
func (d *Discovery) Acting(now time.Time) bool {
	return now.Before(d.ExpiresAt) && d.MinReader <= ReaderLevel
}

// OpenDiscovery reads a discovery document in the spec's order. The second
// result names the roots that valid revocations in raw revoke; it is
// returned even with an error, and the caller must apply it. t is not
// changed.
func OpenDiscovery(raw []byte, t Trust) (*Discovery, []string, error) {
	if len(raw) > MaxDiscoveryBytes {
		return nil, nil, malformed("discovery document over the size cap")
	}
	f, err := parseFile(raw)
	if err != nil {
		return nil, nil, err
	}
	if !f.hasUsable(TypeDiscovery) {
		return nil, nil, f.typeError([]string{TypeDiscovery})
	}
	d, revocations, err := readDiscovery(f.payload)
	if err != nil {
		return nil, nil, err
	}
	var revoked []string
	trust := t
	trust.RevokedRoots = maps.Clone(t.RevokedRoots)
	for _, r := range revocations {
		if !validRevocation(r, t.Roots) {
			continue
		}
		id := KeyID(t.Roots.Primary)
		if trust.RevokedRoots == nil {
			trust.RevokedRoots = map[string]bool{}
		}
		if len(revoked) == 0 {
			revoked = append(revoked, id)
		}
		trust.RevokedRoots[id] = true
	}
	_, prov, err := f.selectType([]string{TypeDiscovery}, func(s jwsSig, typ string) (Provenance, bool) {
		return verifyRoot(s, typ, trust)
	})
	if err != nil {
		return nil, revoked, err
	}
	d.Root = prov
	return d, revoked, nil
}

// readDiscovery applies the payload rules. It returns the root revocation
// files unchecked.
func readDiscovery(payload []byte) (*Discovery, []json.RawMessage, error) {
	p, err := decodeObject(payload)
	if err != nil {
		return nil, nil, err
	}
	d := &Discovery{}
	if d.IssuedAt, err = p.time("issued_at"); err != nil {
		return nil, nil, err
	}
	if d.ExpiresAt, err = p.time("expires_at"); err != nil {
		return nil, nil, err
	}
	if d.MinReader, err = p.integer("min_reader", 1, maxInteger); err != nil {
		return nil, nil, err
	}
	if d.PullInterval, err = p.integer("pull_interval", 1, maxInteger); err != nil {
		return nil, nil, err
	}
	formats, err := p.array("formats")
	if err != nil {
		return nil, nil, err
	}
	for _, item := range formats {
		fm, ferr := readFormat(item)
		if ferr != nil {
			return nil, nil, ferr
		}
		d.Formats = append(d.Formats, fm)
	}
	certs, err := p.array("signing_certs")
	if err != nil {
		return nil, nil, err
	}
	if !allObjects(certs) {
		return nil, nil, malformed("signing_certs item is not an object")
	}
	keys, err := p.array("revoked_keys")
	if err != nil {
		return nil, nil, err
	}
	for _, item := range keys {
		var id string
		if item[0] != '"' || json.Unmarshal(item, &id) != nil || id == "" {
			return nil, nil, malformed("revoked_keys item is not a non-empty string")
		}
		d.RevokedKeys = append(d.RevokedKeys, id)
	}
	revocations, err := p.array("root_revocations")
	if err != nil {
		return nil, nil, err
	}
	if len(revocations) > maxRootRevocations {
		return nil, nil, malformed("more than 4 root_revocations")
	}
	if !allObjects(revocations) {
		return nil, nil, malformed("root_revocations item is not an object")
	}
	return d, revocations, nil
}

func readFormat(raw json.RawMessage) (Format, error) {
	o, err := decodeObject(raw)
	if err != nil {
		return Format{}, err
	}
	var fm Format
	if fm.Format, err = o.integer("format", 0, maxInteger); err != nil {
		return Format{}, err
	}
	if fm.Status, err = o.str("status"); err != nil {
		return Format{}, err
	}
	if fm.ListURL, err = o.str("list_url"); err != nil {
		return Format{}, err
	}
	if fm.ReportURL, err = o.str("report_url"); err != nil {
		return Format{}, err
	}
	if o.has("end_of_support") {
		if fm.EndOfSupport, err = o.time("end_of_support"); err != nil {
			return Format{}, err
		}
	}
	return fm, nil
}

// allObjects reports whether every item is a JSON object; the payload was
// already checked as a whole.
func allObjects(items []json.RawMessage) bool {
	for _, item := range items {
		if item[0] != '{' {
			return false
		}
	}
	return true
}
