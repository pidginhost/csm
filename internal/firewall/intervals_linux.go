//go:build linux

package firewall

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/google/nftables"
)

// NormalizeIntervalElements unions independent start/end pairs of one address
// family, which the kernel refuses while they overlap. Stored source entries
// stay separate; only their kernel view is merged.
// A start without an end represents a range through the family's last address.
func NormalizeIntervalElements(elements []nftables.SetElement) []nftables.SetElement {
	type ipRange struct{ start, end []byte }
	ranges := make([]ipRange, 0, len(elements)/2+1)
	for i := 0; i < len(elements); i++ {
		r := ipRange{start: elements[i].Key}
		if i+1 < len(elements) && elements[i+1].IntervalEnd {
			i++
			r.end = bytes.Clone(elements[i].Key)
			for j := len(r.end) - 1; j >= 0; j-- {
				r.end[j]--
				if r.end[j] != 0xff {
					break
				}
			}
		} else {
			r.end = bytes.Repeat([]byte{0xff}, len(r.start))
		}
		ranges = append(ranges, r)
	}
	slices.SortFunc(ranges, func(a, b ipRange) int { return bytes.Compare(a.start, b.start) })
	var out []nftables.SetElement
	for i := 0; i < len(ranges); {
		merged := ranges[i]
		i++
		for i < len(ranges) {
			next, hasNext := nextIntervalKey(merged.end)
			if hasNext && bytes.Compare(ranges[i].start, next) > 0 {
				break
			}
			if bytes.Compare(ranges[i].end, merged.end) > 0 {
				merged.end = ranges[i].end
			}
			i++
		}
		out = appendIntervalSetElements(out, merged.start, merged.end)
	}
	return out
}

// Preserve the set's key width even when an IPv6 boundary has the numeric
// shape of an IPv4-mapped address.
func nextIntervalKey(key []byte) ([]byte, bool) {
	next := bytes.Clone(key)
	for i := len(next) - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			return next, true
		}
	}
	return nil, false
}

func subnetIntervalElements(entries []SubnetEntry, ipv6 bool, now, lease time.Time) (v4, v6 []nftables.SetElement) {
	for _, entry := range entries {
		if !entry.enforced(now, lease) {
			continue
		}
		_, network, err := net.ParseCIDR(entry.CIDR)
		if err != nil {
			continue
		}
		// The public block path refuses default routes. Old state must obey
		// that same lockout guard when it is restored at startup.
		if ones, _ := network.Mask.Size(); ones == 0 {
			continue
		}
		end := lastIPInRange(network)
		if start := network.IP.To4(); start != nil {
			v4 = appendIntervalSetElements(v4, start, end)
		} else if ipv6 {
			v6 = appendIntervalSetElements(v6, network.IP.To16(), end)
		}
	}
	return NormalizeIntervalElements(v4), NormalizeIntervalElements(v6)
}

// Rebuild the union in one transaction. Deleting the original boundaries of
// an overlapping entry could otherwise remove a different source's protection.
func (e *Engine) replaceBlockedSubnetSets(entries []SubnetEntry, act *journalAction) error {
	now := e.expiryNow()
	if err := act.checkUndoExpiryLocked(now); err != nil {
		return err
	}
	// A non-lasting connection only dials at Flush and cannot fail here. A
	// separate batch also makes any queue error discard the entire update.
	conn, _ := nftables.New(nftables.WithSockOptions(applyNFTSocketBuffer), nftables.WithNetNSFd(e.conn.NetNS), nftables.WithTestDial(e.conn.TestDial))
	if err := e.queueBlockedSubnetSets(conn, entries, now, blockFamilies{v4: true, v6: true}); err != nil {
		return err
	}
	if err := act.flushed(conn.Flush()); err != nil {
		return fmt.Errorf("replacing subnet sets: %w", err)
	}
	return nil
}

// subnetSets selects installed sets even while a pending reload changes
// the configured families. Only Apply replaces the installed table.
func (e *Engine) subnetSets(families blockFamilies) [2]*nftables.Set {
	var sets [2]*nftables.Set
	if families.v4 {
		sets[0] = e.setBlockedNet
	}
	if families.v6 {
		sets[1] = e.setBlockedNet6
	}
	return sets
}

func (e *Engine) queueBlockedSubnetSets(conn *nftables.Conn, entries []SubnetEntry, now time.Time, families blockFamilies) error {
	sets := e.subnetSets(families)
	v4, v6 := subnetIntervalElements(entries, sets[1] != nil, now, e.leaseAtLocked(now))
	elements := [2][]nftables.SetElement{v4, v6}
	for i, set := range sets {
		if set == nil {
			continue
		}
		conn.FlushSet(set)
		if err := addElementsChunked(conn, set, elements[i]); err != nil {
			return err
		}
	}
	return nil
}

// addrRange is an inclusive range of addresses of one family.
type addrRange struct{ lo, hi netip.Addr }

// prefixRange is the first and last address of p.
func prefixRange(p netip.Prefix) addrRange {
	lo := p.Masked().Addr()
	b := lo.AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	hi, _ := netip.AddrFromSlice(b)
	return addrRange{lo, hi}
}

// subnetPrefix is a subnet row's CIDR as a masked prefix.
func subnetPrefix(cidr string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(cidr)
	return p.Masked(), err == nil
}

// intervalRanges reads an interval set's elements, in any dump order, as
// the ranges they hold, adjacent ones merged. A start with no end runs
// through the family's last address.
func intervalRanges(elements []nftables.SetElement) []addrRange {
	return readIntervalRanges(elements, true)
}

// Deletion needs the original pairs, including both boundaries at a shared key.
func readIntervalRanges(elements []nftables.SetElement, mergeAdjacent bool) []addrRange {
	sorted := slices.Clone(elements)
	slices.SortStableFunc(sorted, func(a, b nftables.SetElement) int {
		if c := bytes.Compare(a.Key, b.Key); c != 0 || a.IntervalEnd == b.IntervalEnd {
			return c
		}
		// An end and a start at one key: the earlier range closes first.
		if a.IntervalEnd {
			return -1
		}
		return 1
	})
	var out []addrRange
	var open netip.Addr
	for _, el := range sorted {
		addr, ok := netip.AddrFromSlice(el.Key)
		switch {
		case !ok:
		case !el.IntervalEnd && !open.IsValid():
			open = addr
			if n := len(out); mergeAdjacent && n > 0 && out[n-1].hi.Next() == addr {
				open, out = out[n-1].lo, out[:n-1]
			}
		case el.IntervalEnd && open.IsValid():
			out = append(out, addrRange{open, addr.Prev()})
			open = netip.Addr{}
		}
	}
	if open.IsValid() {
		out = append(out, addrRange{open, prefixRange(netip.PrefixFrom(open, 0)).hi})
	}
	return out
}

// rangesCover reports whether one of ranges holds every address of p.
func rangesCover(ranges []addrRange, p netip.Prefix) bool {
	want := prefixRange(p)
	return slices.ContainsFunc(ranges, func(r addrRange) bool {
		return r.lo.Compare(want.lo) <= 0 && want.hi.Compare(r.hi) <= 0
	})
}

// rangeInside reports whether every address of r lies in one of prefixes.
func rangeInside(r addrRange, prefixes []netip.Prefix) bool {
	for at := r.lo; ; {
		i := slices.IndexFunc(prefixes, func(q netip.Prefix) bool { return q.Contains(at) })
		if i < 0 {
			return false
		}
		last := prefixRange(prefixes[i]).hi
		if last.Compare(r.hi) >= 0 {
			return true
		}
		at = last.Next()
	}
}

func (e *Engine) updateSubnetMutation(prior, next FirewallState, req ActionRequest, budget *ScanAdmission) (resultErr error) {
	if e.lifecycle != nil {
		return e.runDurableLocked(req, budget, next)
	}

	act, beginErr := e.beginActionLocked(req, "", prior, next)
	if beginErr != nil {
		return beginErr
	}
	defer act.finishFailure(&resultErr)
	if err := e.persistFirewallIntent(prior, next); err != nil {
		return fmt.Errorf("persisting subnet change: %w", err)
	}
	if err := e.replaceBlockedSubnetSets(next.BlockedNet, act); err != nil {
		if restoreErr := act.restored(e.saveState(&prior)); restoreErr != nil {
			return fmt.Errorf("%w (state restore failed: %v)", err, restoreErr)
		}
		return err
	}
	return act.finish(nil)
}
