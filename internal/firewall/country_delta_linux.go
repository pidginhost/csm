package firewall

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/google/nftables"
)

// A country may never have had a list for this family. After rollback
// allow a missing file only if no restored range would be lost.
func (e *Engine) checkRestoredCountryListLocked(f countryFill) error {
	conn, err := newLifecycleConnWithin(e, countryRefreshTimeout)
	if err != nil {
		return err
	}
	elements, err := e.blockSnapshotElementsLocked(conn, f.set)
	if err != nil {
		return err
	}
	var next addrRange
	for _, live := range intervalRanges(elements) {
		for next.hi.Compare(live.lo) < 0 && len(f.prefixes) > 0 {
			next = f.nextRange()
		}
		if next.lo.Compare(live.lo) > 0 || next.hi.Compare(live.hi) < 0 {
			return fmt.Errorf("missing list %s would shrink restored set %s", f.missing, f.set.Name)
		}
	}
	return nil
}

// When the full replacement exceeds the socket limit, omit identical
// intervals. Keep both boundaries of a changed interval together, even
// when one boundary has not moved.
func (e *Engine) refreshCountryDeltaLocked(fills []countryFill, files map[string]bool) error {
	conn, err := newLifecycleConnWithin(e, countryRefreshTimeout)
	if err != nil {
		return err
	}
	var remove, add []addrRange
	for _, f := range fills {
		elements, err := e.blockSnapshotElementsLocked(conn, f.set)
		if err != nil {
			return fmt.Errorf("reading %s before country refresh: %w", f.set.Name, err)
		}
		live := readIntervalRanges(elements, false)
		for len(f.prefixes) > 0 {
			r := f.nextRange()
			for len(live) > 0 && live[0].lo.Compare(r.lo) < 0 {
				remove, live = append(remove, live[0]), live[1:]
			}
			// A restored set may split one unchanged range at shared keys.
			// Leave all its pairs alone or remove them exactly as installed.
			if len(live) > 0 && live[0].lo == r.lo {
				n := 1
				for n < len(live) && live[n-1].hi.Next() == live[n].lo {
					n++
				}
				if live[n-1].hi == r.hi {
					live = live[n:]
					continue
				}
				remove, live = append(remove, live[:n]...), live[n:]
			}
			add = append(add, r)
		}
		remove = append(remove, live...)
	}
	// Every removal must commit with all additions. If even the delta
	// is too large, refuse it without ever flushing a live set.
	if len(remove) > 0 {
		if err := e.queueCountryRanges(conn, remove, true); err != nil {
			return err
		}
		if err := e.queueCountryRanges(conn, add, false); err != nil {
			return err
		}
		err := e.flushCountryListsLocked(conn, files)
		if overSocketLimit(err) {
			return fmt.Errorf("too many changed ranges for this host's socket limit, run csm firewall restart to load them: %w", err)
		}
		return err
	}

	// Only disjoint additions remain. No batch can reduce coverage.
	// Undo these additions on refusal, never the existing ranges.
	for start := 0; start < len(add); start += countryBatchRanges {
		end := min(start+countryBatchRanges, len(add))
		err := e.sendCountryBatchLocked(add[start:end], false)
		if err == nil {
			continue
		}
		var undoErr error
		if !kernelRejected(err) {
			// A lost acknowledgement can hide a committed last batch.
			undoErr = e.sendCountryBatchLocked(add[start:end], true)
		}
		for batch := range slices.Chunk(add[:start], countryBatchRanges) {
			undoErr = errors.Join(undoErr, e.sendCountryBatchLocked(batch, true))
		}
		if undoErr != nil {
			e.countryFiles, e.countryLoaded = nil, [sha256.Size]byte{}
			return errors.Join(err, fmt.Errorf("undoing country additions: %w", undoErr))
		}
		return err
	}
	return nil
}

func (e *Engine) sendCountryBatchLocked(ranges []addrRange, remove bool) error {
	conn, err := newLifecycleConnWithin(e, countryRefreshTimeout)
	if err != nil {
		return err
	}
	if err := e.queueCountryRanges(conn, ranges, remove); err != nil {
		return err
	}
	return conn.Flush()
}

func (e *Engine) queueCountryRanges(conn *nftables.Conn, ranges []addrRange, remove bool) error {
	for len(ranges) > 0 {
		v4 := ranges[0].lo.Is4()
		set := e.setCountry
		if !v4 {
			set = e.setCountry6
		}
		// One netlink attribute must fit both boundaries of each range.
		var elements []nftables.SetElement
		for len(ranges) > 0 && ranges[0].lo.Is4() == v4 && len(elements) < 1000 {
			r := ranges[0]
			ranges = ranges[1:]
			elements = appendIntervalSetElements(elements, r.lo.AsSlice(), r.hi.AsSlice())
		}
		if remove {
			if err := conn.SetDeleteElements(set, elements); err != nil {
				return err
			}
		} else if err := conn.SetAddElements(set, elements); err != nil {
			return err
		}
	}
	return nil
}
