package admission

import (
	"net/netip"
	"slices"
	"time"
)

// SourceRange is the range an address counts toward a netblock in: its
// IPv4 /24 or its IPv6 /64. An IPv4-mapped address counts as IPv4.
func SourceRange(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	bits := 64
	if addr.Is4() {
		bits = 24
	}
	p, _ := addr.Prefix(bits)
	return p
}

// NetblockPolicy is the rule that blocks a source range once Threshold of
// its addresses had blocks verified within Window. Execute is whether
// admission runs the ranges the rule derives instead of previewing them.
type NetblockPolicy struct {
	Enabled   bool
	Threshold int
	Window    time.Duration
	Execute   bool
}

// netblockMinMembers is the fewest members a record keeps, so a threshold
// raised on reload still finds the blocks it needs.
const netblockMinMembers = 16

// NetblockMember is an address whose block was verified at Verified.
type NetblockMember struct {
	Addr     netip.Addr
	Verified time.Time
}

// NetblockRecord holds a source range's newest verified address blocks,
// one per address and newest first, and when a range on exactly that
// source range was last verified. Every member was verified after it: a
// range answers the blocks before it.
type NetblockRecord struct {
	Members  []NetblockMember
	Answered time.Time
}

// newerFirst orders members newest first, ties by address.
func newerFirst(a, b NetblockMember) int {
	if c := b.Verified.Compare(a.Verified); c != 0 {
		return c
	}
	return a.Addr.Compare(b.Addr)
}

// Add records addr's block verified at at, as the ledger reads now. An
// address keeps its latest verification; members older than
// HistoryRetention go, and the newest max(Threshold, 16) stay. A block at
// or before the latest range, or older than the history, changes nothing
// and reports false.
func (r NetblockRecord) Add(addr netip.Addr, at, now time.Time, p NetblockPolicy) (NetblockRecord, bool) {
	if !at.After(r.Answered) || !now.Before(at.Add(HistoryRetention)) {
		return r, false
	}
	members := make([]NetblockMember, 0, len(r.Members)+1)
	added := NetblockMember{Addr: addr, Verified: at}
	for _, m := range r.Members {
		if m.Addr != addr {
			members = append(members, m)
		} else if m.Verified.After(at) {
			added.Verified = m.Verified
		}
	}
	members = append(members, added)
	slices.SortFunc(members, newerFirst)
	keep := slices.IndexFunc(members, func(m NetblockMember) bool { return !now.Before(m.Verified.Add(HistoryRetention)) })
	if keep < 0 {
		keep = len(members)
	}
	r.Members = members[:min(keep, max(p.Threshold, netblockMinMembers))]
	return r, true
}

// Answer records a range verified at at on exactly this source range: the
// members it answered never count again.
func (r NetblockRecord) Answer(at time.Time) NetblockRecord {
	if at.After(r.Answered) {
		r.Answered = at
	}
	r.Members = slices.DeleteFunc(slices.Clone(r.Members), func(m NetblockMember) bool { return !m.Verified.After(r.Answered) })
	return r
}

// Count is how many members were verified within p's window before now.
func (r NetblockRecord) Count(now time.Time, p NetblockPolicy) int {
	n := 0
	for _, m := range r.Members {
		if !now.Before(m.Verified.Add(p.Window)) {
			break
		}
		n++
	}
	return n
}

// Expired reports whether the record no longer counts or answers anything:
// its newest member and its latest range are older than the history.
func (r NetblockRecord) Expired(now time.Time) bool {
	return (len(r.Members) == 0 || !now.Before(r.Members[0].Verified.Add(HistoryRetention))) &&
		!now.Before(r.Answered.Add(HistoryRetention))
}

const netblockRecordVersion = 1

type netblockRecordRecord struct {
	V        uint8                  `json:"v"`
	Answered int64                  `json:"answered,omitempty"`
	Members  []netblockMemberRecord `json:"members,omitempty"`
}

type netblockMemberRecord struct {
	Addr     string `json:"addr"`
	Verified int64  `json:"verified"`
}

func (r NetblockRecord) record() (netblockRecordRecord, bool) {
	rec := netblockRecordRecord{V: netblockRecordVersion}
	var ok bool
	if !r.Answered.IsZero() {
		if rec.Answered, ok = unixNano(r.Answered); !ok || rec.Answered < 0 {
			return rec, false
		}
	}
	seen := make(map[netip.Addr]bool, len(r.Members))
	for i, m := range r.Members {
		at, ok := unixNano(m.Verified)
		if !ok || at < 0 || !m.Addr.IsValid() || m.Addr.Zone() != "" || m.Addr.Is4In6() || seen[m.Addr] ||
			!m.Verified.After(r.Answered) || (i > 0 && newerFirst(r.Members[i-1], m) >= 0) {
			return rec, false
		}
		seen[m.Addr] = true
		rec.Members = append(rec.Members, netblockMemberRecord{Addr: m.Addr.String(), Verified: at})
	}
	return rec, true
}

func (r NetblockRecord) MarshalBinary() ([]byte, error) {
	rec, ok := r.record()
	if !ok {
		return nil, refuse(ReasonInvalid, "netblock record is inconsistent")
	}
	return sealRecord(rec)
}

// UnmarshalNetblockRecord decodes a stored netblock record and checks its
// invariants.
func UnmarshalNetblockRecord(data []byte) (NetblockRecord, error) {
	var rec netblockRecordRecord
	if openRecord(data, &rec) != nil || rec.V != netblockRecordVersion {
		return NetblockRecord{}, ErrCorruptRecord
	}
	r := NetblockRecord{Answered: fromNano(rec.Answered)}
	for _, m := range rec.Members {
		addr, err := netip.ParseAddr(m.Addr)
		if err != nil {
			return NetblockRecord{}, ErrCorruptRecord
		}
		r.Members = append(r.Members, NetblockMember{Addr: addr, Verified: fromNano(m.Verified)})
	}
	if again, ok := r.record(); !ok || again.Answered != rec.Answered || !slices.Equal(again.Members, rec.Members) {
		return NetblockRecord{}, ErrCorruptRecord
	}
	return r, nil
}
