package firewall

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/geoip"
)

// Two thousand IPv6 intervals take about 128 KiB, below the default socket
// buffer even if the kernel refuses our request to enlarge it.
const countryBatchRanges = 2000

// The kernel takes a whole refresh in one call. Leave time for a very large
// list on a slow host: about 2 seconds for 300,000 ranges under emulation.
const countryRefreshTimeout = 30 * time.Second

type countryFill struct {
	set      *nftables.Set
	prefixes []netip.Prefix
	first    map[string]netip.Addr
	missing  string
}

// Keep the lists compact. Expanding every prefix to two netlink elements
// before sorting would multiply the worker's maximum reply many times over.
func (f *countryFill) nextRange() addrRange {
	r := prefixRange(f.prefixes[0])
	f.prefixes = f.prefixes[1:]
	for len(f.prefixes) > 0 {
		next := f.prefixes[0]
		if next.Addr().Compare(r.hi) > 0 && next.Addr() != r.hi.Next() {
			break
		}
		if end := prefixRange(next).hi; end.Compare(r.hi) > 0 {
			r.hi = end
		}
		f.prefixes = f.prefixes[1:]
	}
	return r
}

func (f *countryFill) take(limit int) []nftables.SetElement {
	var elements []nftables.SetElement
	for len(f.prefixes) > 0 && len(elements) < 2*limit {
		r := f.nextRange()
		elements = appendIntervalSetElements(elements, r.lo.AsSlice(), r.hi.AsSlice())
	}
	return elements
}

func (e *Engine) readCountryLists() ([]countryFill, map[string]bool, error) {
	dir := e.countryDBDir()
	fills := []countryFill{{set: e.setCountry}}
	if e.setCountry6 != nil {
		fills = append(fills, countryFill{set: e.setCountry6})
	}
	seen := make(map[string]bool)
	files := make(map[string]bool)
	var missing []string
	var problems []error
	for _, raw := range e.cfg.CountryBlock {
		code, ok := geoip.CountryCode(raw)
		if !ok || seen[code] {
			continue
		}
		seen[code] = true
		for i := range fills {
			name := code + ".cidr"
			if i == 1 {
				name += "6"
			}
			path := filepath.Join(dir, name)
			data, err := readCountryList(path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				problems = append(problems, err)
				continue
			}
			f := &fills[i]
			var first netip.Addr
			for p := range countryPrefixes(data, i == 1) {
				if !first.IsValid() || p.Addr().Less(first) {
					first = p.Addr()
				}
				f.prefixes = append(f.prefixes, p)
			}
			switch {
			case first.IsValid():
				files[name] = true
				if f.first == nil {
					f.first = make(map[string]netip.Addr)
				}
				f.first[name] = first
			case e.countryFiles[name]:
				// A country may never have had IPv6. Only a list that
				// contributed to the live sets must still be usable.
				problems = append(problems, fmt.Errorf("no usable ranges remain in %s", path))
			default:
				f.missing = path
			}
		}
		if !files[code+".cidr"] {
			missing = append(missing, code)
		}
	}
	if len(missing) > 0 {
		fix := "run csm firewall update-geoip"
		if e.cfg.CountryDBPath != "" {
			fix = "supply the missing country lists"
		}
		fmt.Fprintf(os.Stderr, "firewall: no IPv4 country list for %s in %s, %s\n",
			strings.Join(missing, ", "), dir, fix)
	}
	for i := range fills {
		slices.SortFunc(fills[i].prefixes, netip.Prefix.Compare)
	}
	return fills, files, errors.Join(problems...)
}

func (e *Engine) loadInitialCountrySetsLocked() {
	// A durable apply can verify the new table after a lost reply left
	// the old set handles installed. The verified configuration determines
	// which names exist, including when a family was switched off.
	if e.lifecycle != nil {
		e.countryFiles, e.countryLoaded = make(map[string]bool), [sha256.Size]byte{}
		e.setCountry, e.setCountry6 = nil, nil
		if countryBlockingActive(e.cfg) {
			e.setCountry = &nftables.Set{Table: e.table, Name: "country_blocked", KeyType: nftables.TypeIPAddr, Interval: true}
			if e.cfg.IPv6 {
				e.setCountry6 = &nftables.Set{Table: e.table, Name: "country_blocked6", KeyType: nftables.TypeIP6Addr, Interval: true}
			}
		}
	}
	if e.setCountry == nil {
		return
	}
	// Install every available country even if another file was unreadable.
	fills, files, readErr := e.readCountryLists()
	if err := errors.Join(readErr, e.sendCountryListsLocked(fills, files, false)); err != nil {
		fmt.Fprintf(os.Stderr, "firewall: country blocking is incomplete: %v\n", err)
		return
	}
	e.countryLoaded = countryDigest(fills)
}

// countryDigest identifies the ranges the lists block, not their files.
func countryDigest(fills []countryFill) (sum [sha256.Size]byte) {
	h := sha256.New()
	var line []byte
	for _, f := range fills {
		for len(f.prefixes) > 0 {
			r := f.nextRange()
			line = append(r.lo.AppendTo(line[:0]), '-')
			line = append(r.hi.AppendTo(line), '\n')
			_, _ = h.Write(line) // A hash never fails to write.
		}
	}
	h.Sum(sum[:0])
	return sum
}

// sendCountryListsLocked adds the ranges to the live sets, or replaces what
// the sets hold. As one transaction the kernel takes all of it or nothing. In
// batches, a refused one does not cost a starting firewall those before it.
func (e *Engine) sendCountryListsLocked(fills []countryFill, files map[string]bool, replace bool) error {
	timeout := countryRefreshTimeout
	if !replace {
		timeout = lifecycleSocketTimeout
	}
	conn, err := newLifecycleConnWithin(e, timeout)
	if err != nil {
		return err
	}
	// Count intervals, not boundaries. A final interval through the last
	// address has no end and must not leave odd room for the next family.
	room := countryBatchRanges
	var loaded [2]int
	queued := make(map[string]bool)
	for i, f := range fills {
		if replace {
			conn.FlushSet(f.set)
		}
		for len(f.prefixes) > 0 {
			elements := f.take(room)
			if err = addElementsChunked(conn, f.set, elements); err != nil {
				return err
			}
			ranges := (len(elements) + 1) / 2
			loaded[i] += ranges
			if replace {
				continue
			}
			room -= ranges
			// Prefixes are sorted and overlapping ranges stay together.
			// Only files reached by this batch can contribute if it commits.
			for name, first := range f.first {
				if len(f.prefixes) == 0 || first.Less(f.prefixes[0].Addr()) {
					queued[name] = true
				}
			}
			if room > 0 {
				continue
			}
			room = countryBatchRanges
			if err = e.flushCountryListsLocked(conn, queued); err != nil {
				return fmt.Errorf("loading %s: %w", f.set.Name, err)
			}
			maps.Copy(e.countryFiles, queued)
		}
	}
	err = e.flushCountryListsLocked(conn, files)
	if replace && overSocketLimit(err) {
		err = e.refreshCountryDeltaLocked(fills, files)
	}
	if err != nil {
		return err
	}
	e.countryFiles = files
	fmt.Fprintf(os.Stderr, "firewall: loaded %d IPv4 and %d IPv6 country block ranges for %v\n", loaded[0], loaded[1], e.cfg.CountryBlock)
	return nil
}

// Only a socket size limit calls for a smaller request. An EMSGSIZE in the
// kernel's reply is a refusal of the transaction.
func overSocketLimit(err error) bool {
	var socketErr *os.SyscallError
	for errors.As(err, &socketErr) {
		if socketErr.Syscall == "sendmsg" {
			return errors.Is(socketErr, unix.EMSGSIZE)
		}
		err = socketErr.Err
	}
	return false
}

func (e *Engine) flushCountryListsLocked(conn *nftables.Conn, files map[string]bool) error {
	err := conn.Flush()
	if err != nil && !overSocketLimit(err) && !kernelRejected(err) {
		// A lost reply leaves either list live. Protect both sets of
		// sources until a successful replacement settles which one.
		e.countryLoaded = [sha256.Size]byte{}
		if e.countryFiles != nil {
			maps.Copy(e.countryFiles, files)
		}
	}
	return err
}

// RefreshCountrySets loads the country lists again into the running firewall.
func (e *Engine) RefreshCountrySets() error { return e.refreshCountrySets(true) }

// RefreshChangedCountrySets does the same unless the running firewall already
// holds these lists.
func (e *Engine) RefreshChangedCountrySets() error { return e.refreshCountrySets(false) }

func (e *Engine) refreshCountrySets(always bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !countryBlockingActive(e.cfg) || e.setCountry == nil && e.table == nil {
		return nil
	}
	if err := e.lifecycleReadyLocked(); err != nil {
		return err
	}
	if e.countryFiles == nil {
		// After an uncertain table swap even the installed families may
		// differ from both the old handles and the pending configuration.
		sets, err := e.mutableSetsLocked()
		if err != nil {
			return err
		}
		e.setCountry, e.setCountry6 = sets["country_blocked"], sets["country_blocked6"]
	}
	if e.setCountry == nil {
		return nil
	}
	fills, files, err := e.readCountryLists()
	if err != nil {
		return err
	}
	digest := countryDigest(fills)
	if !always && digest == e.countryLoaded {
		e.countryFiles = files
		return nil
	}
	if e.countryFiles == nil {
		// A restored table has no record of which files contributed.
		for _, f := range fills {
			if f.missing != "" {
				if err = e.checkRestoredCountryListLocked(f); err != nil {
					return err
				}
			}
		}
	}
	if err = e.sendCountryListsLocked(fills, files, true); err != nil {
		return err
	}
	e.countryLoaded = digest
	return nil
}
