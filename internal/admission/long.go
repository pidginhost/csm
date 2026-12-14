package admission

import (
	"math"
	"time"
)

// LongLifetime is the longest an automatic block lasts under admission,
// unless the configured block expiry is longer.
const LongLifetime = 30 * 24 * time.Hour

// RetirementDue is the first time recovery can check an unknown outcome.
func (a AttemptRecord) RetirementDue(lease time.Duration) time.Time {
	if lease > 0 {
		if drain := a.Reserved.Add(lease); drain.Before(a.ExpiresAt) {
			return drain
		}
	}
	return a.ExpiresAt
}

// LongRenewal is how long after a long block ends the next block of its
// address is long again.
const LongRenewal = 30 * 24 * time.Hour

// LongRecordLimit bounds the long-block records the ledger keeps.
const LongRecordLimit = TemporaryCapacity

// LongBlockCap is how many long blocks may hold temporary set slots under
// the configured temporary limit: a quarter of the automatic capacity.
func LongBlockCap(limit int) int { return AutomaticCapacity(limit) / 4 }

// LongPolicy is the rule that makes an address's block long: Count blocks
// within Interval.
type LongPolicy struct {
	Enabled  bool
	Count    int
	Interval time.Duration
}

// LongRecord counts an address's blocks within the current window and
// remembers when its last long block ends.
type LongRecord struct {
	WindowStart time.Time
	Strikes     int
	LongEnd     time.Time
}

// Strike counts a block at now, starting a new window when the current
// one passed. A non-zero longEnd records the end of a long block.
func (r LongRecord) Strike(now time.Time, p LongPolicy, longEnd time.Time) LongRecord {
	if r.WindowStart.IsZero() || !now.Before(r.WindowStart.Add(p.Interval)) {
		r.WindowStart, r.Strikes = now, 1
	} else if r.Strikes < math.MaxInt {
		r.Strikes++
	}
	if !longEnd.IsZero() {
		r.LongEnd = longEnd
	}
	return r
}

// Due reports whether the next block at now is long: the window holds
// enough strikes, or an earlier long block ended within LongRenewal.
func (r LongRecord) Due(now time.Time, p LongPolicy) bool {
	if !p.Enabled || p.Count <= 0 {
		return false
	}
	return (now.Before(r.WindowStart.Add(p.Interval)) && r.Strikes >= p.Count) ||
		(!r.LongEnd.IsZero() && !now.Before(r.LongEnd) && now.Before(r.LongEnd.Add(LongRenewal)))
}

// Expired reports whether the record no longer affects any block: its
// window and any renewal have passed.
func (r LongRecord) Expired(now time.Time, p LongPolicy) bool {
	return !now.Before(r.ExpiresAt(p))
}

// ExpiresAt is when the record's window and any renewal have passed.
func (r LongRecord) ExpiresAt(p LongPolicy) time.Time {
	until := r.WindowStart.Add(p.Interval)
	if !r.LongEnd.IsZero() {
		if renewal := r.LongEnd.Add(LongRenewal); renewal.After(until) {
			until = renewal
		}
	}
	return until
}

const longRecordVersion = 1

type longRecordRecord struct {
	V           uint8 `json:"v"`
	WindowStart int64 `json:"window_start,omitempty"`
	Strikes     int   `json:"strikes,omitempty"`
	LongEnd     int64 `json:"long_end,omitempty"`
}

func (r LongRecord) record() (longRecordRecord, bool) {
	rec := longRecordRecord{V: longRecordVersion, Strikes: r.Strikes}
	var ok bool
	if !r.WindowStart.IsZero() {
		if rec.WindowStart, ok = unixNano(r.WindowStart); !ok || rec.WindowStart < 0 {
			return rec, false
		}
	}
	if !r.LongEnd.IsZero() {
		if rec.LongEnd, ok = unixNano(r.LongEnd); !ok || rec.LongEnd < 0 {
			return rec, false
		}
	}
	// A window always holds a strike, and only a counted block was long.
	valid := r.Strikes >= 0 && (r.Strikes > 0) == (rec.WindowStart != 0) && (rec.LongEnd == 0 || r.Strikes > 0)
	return rec, valid
}

func (r LongRecord) MarshalBinary() ([]byte, error) {
	rec, ok := r.record()
	if !ok {
		return nil, refuse(ReasonInvalid, "long-block record is inconsistent")
	}
	return sealRecord(rec)
}

// UnmarshalLongRecord decodes a stored long-block record and checks its
// invariants.
func UnmarshalLongRecord(data []byte) (LongRecord, error) {
	var rec longRecordRecord
	if openRecord(data, &rec) != nil || rec.V != longRecordVersion {
		return LongRecord{}, ErrCorruptRecord
	}
	r := LongRecord{WindowStart: fromNano(rec.WindowStart), Strikes: rec.Strikes, LongEnd: fromNano(rec.LongEnd)}
	if again, ok := r.record(); !ok || again != rec {
		return LongRecord{}, ErrCorruptRecord
	}
	return r, nil
}
