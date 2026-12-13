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

// Every member still in the history has a distinct verified candidate.
// Even the oldest history format charges at least its attempt chain and
// history entry. A higher threshold cannot need a larger record.
const maxNetblockMembers = HistoryBytes / (maxAttemptChainBytes + MaxHistoryEntryBytes)

// Allow for a full IPv6 address and a 19-digit time per JSON member,
// plus the version, prefix, range mark and checksum.
const maxNetblockRecordBytes = 128 + 84*maxNetblockMembers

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
	Prefix   netip.Prefix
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
	if !r.Prefix.IsValid() {
		r.Prefix = SourceRange(addr)
	}
	limit := min(max(p.Threshold, netblockMinMembers), maxNetblockMembers)
	members := make([]NetblockMember, 0, min(len(r.Members), limit)+1)
	added := NetblockMember{Addr: addr, Verified: at}
	for _, m := range r.Members {
		if len(members) == limit || !now.Before(m.Verified.Add(HistoryRetention)) {
			break
		}
		if m.Addr != addr {
			members = append(members, m)
		} else if m.Verified.After(at) {
			added.Verified = m.Verified
		}
	}
	i, _ := slices.BinarySearchFunc(members, added, newerFirst)
	members = slices.Insert(members, i, added)
	r.Members = members[:min(len(members), limit)]
	return r, true
}

// Answer records a range verified at at on exactly this source range: the
// members it answered never count again.
func (r NetblockRecord) Answer(at time.Time) NetblockRecord {
	if at.After(r.Answered) {
		r.Answered = at
	}
	keep := 0
	for keep < len(r.Members) && r.Members[keep].Verified.After(r.Answered) {
		keep++
	}
	r.Members = slices.Clone(r.Members[:keep])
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
	return !now.Before(r.ExpiresAt())
}

// ExpiresAt is the first time the table may evict this record.
func (r NetblockRecord) ExpiresAt() time.Time {
	if len(r.Members) != 0 {
		return r.Members[0].Verified.Add(HistoryRetention)
	}
	return r.Answered.Add(HistoryRetention)
}

const netblockRecordVersion = 1

type netblockRecordRecord struct {
	V        uint8                  `json:"v"`
	Prefix   string                 `json:"prefix"`
	Answered int64                  `json:"answered,omitempty"`
	Members  []netblockMemberRecord `json:"members,omitempty"`
}

type netblockMemberRecord struct {
	Addr     string `json:"addr"`
	Verified int64  `json:"verified"`
}

func (r NetblockRecord) record() (netblockRecordRecord, bool) {
	rec := netblockRecordRecord{V: netblockRecordVersion}
	if len(r.Members) > maxNetblockMembers {
		return rec, false
	}
	if !r.Prefix.IsValid() && len(r.Members) != 0 {
		r.Prefix = SourceRange(r.Members[0].Addr)
	}
	if !r.Prefix.IsValid() || r.Prefix != SourceRange(r.Prefix.Addr()) {
		return rec, false
	}
	rec.Prefix = r.Prefix.String()
	var ok bool
	if !r.Answered.IsZero() {
		if rec.Answered, ok = unixNano(r.Answered); !ok || rec.Answered < 0 {
			return rec, false
		}
	}
	seen := make(map[netip.Addr]bool, len(r.Members))
	rec.Members = make([]netblockMemberRecord, 0, len(r.Members))
	for i, m := range r.Members {
		at, ok := unixNano(m.Verified)
		if !ok || at < 0 || !r.Prefix.Contains(m.Addr) || m.Addr.Is4In6() || seen[m.Addr] ||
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
	if len(data) > maxNetblockRecordBytes || openRecord(data, &rec) != nil || rec.V != netblockRecordVersion || len(rec.Members) > maxNetblockMembers {
		return NetblockRecord{}, ErrCorruptRecord
	}
	prefix, err := netip.ParsePrefix(rec.Prefix)
	if err != nil || prefix.String() != rec.Prefix {
		return NetblockRecord{}, ErrCorruptRecord
	}
	r := NetblockRecord{Prefix: prefix, Answered: fromNano(rec.Answered), Members: make([]NetblockMember, 0, len(rec.Members))}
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
