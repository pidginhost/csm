package firewall

import (
	"crypto/sha256"
	"errors"
	"fmt"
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
}

// Keep the lists compact. Expanding every prefix to two netlink elements
// before sorting would multiply the worker's maximum reply many times over.
func (f *countryFill) take(limit int) []nftables.SetElement {
	var elements []nftables.SetElement
	for len(f.prefixes) > 0 && len(elements) < 2*limit {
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
			before := len(f.prefixes)
			f.prefixes = slices.AppendSeq(f.prefixes, countryPrefixes(data, i == 1))
			if len(f.prefixes) > before {
				files[name] = true
			} else if e.countryFiles[name] {
				// A country may never have had IPv6. Only a list that
				// contributed to the live sets must still be usable.
				problems = append(problems, fmt.Errorf("no usable ranges remain in %s", path))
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
	e.countryFiles, e.countryLoaded = nil, [sha256.Size]byte{}
	if e.setCountry == nil {
		return
	}
	// Install every available country even if another file was unreadable.
	fills, files, readErr := e.readCountryLists()
	if err := errors.Join(readErr, e.sendCountryListsLocked(fills, files, false, true)); err != nil {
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
		for _, p := range f.prefixes {
			line = append(p.AppendTo(line[:0]), '\n')
			_, _ = h.Write(line) // A hash never fails to write.
		}
	}
	h.Sum(sum[:0])
	return sum
}

// sendCountryListsLocked adds the ranges to the live sets, or replaces what
// the sets hold. As one transaction the kernel takes all of it or nothing. In
// batches, a refused one does not cost a starting firewall those before it.
func (e *Engine) sendCountryListsLocked(fills []countryFill, files map[string]bool, replace, batches bool) error {
	timeout := countryRefreshTimeout
	if batches {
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
	for i, f := range fills {
		if replace {
			conn.FlushSet(f.set)
		}
		for len(f.prefixes) > 0 {
			elements := f.take(room)
			if err := addElementsChunked(conn, f.set, elements); err != nil {
				return err
			}
			ranges := (len(elements) + 1) / 2
			loaded[i] += ranges
			room -= ranges
			if room > 0 {
				continue
			}
			room = countryBatchRanges
			if !batches {
				continue
			}
			if err := conn.Flush(); err != nil {
				return fmt.Errorf("loading %s: %w", f.set.Name, err)
			}
			// Even if a later batch fails, some of these sources
			// already contribute to the live sets.
			e.countryFiles = files
		}
	}
	if err := conn.Flush(); err != nil {
		return err
	}
	e.countryFiles = files
	fmt.Fprintf(os.Stderr, "firewall: loaded %d IPv4 and %d IPv6 country block ranges for %v\n", loaded[0], loaded[1], e.cfg.CountryBlock)
	return nil
}

// RefreshCountrySets loads the country lists again into the running firewall.
func (e *Engine) RefreshCountrySets() error { return e.refreshCountrySets(true) }

// RefreshChangedCountrySets does the same unless the running firewall already
// holds these lists.
func (e *Engine) RefreshChangedCountrySets() error { return e.refreshCountrySets(false) }

func (e *Engine) refreshCountrySets(always bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.setCountry == nil {
		return nil
	}
	if err := e.lifecycleReadyLocked(); err != nil {
		return err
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
	// A lost reply can hide a completed transaction.
	e.countryLoaded = [sha256.Size]byte{}
	err = e.sendCountryListsLocked(fills, files, true, false)
	if errors.Is(err, unix.EMSGSIZE) {
		// shortcut: a container that may not enlarge its socket buffer has a
		// short gap here on large lists, load a second set if that matters.
		if err = e.sendCountryListsLocked(fills, files, true, true); err != nil {
			err = fmt.Errorf("country blocking is incomplete: %w", err)
		}
	}
	if err == nil {
		e.countryLoaded = digest
	}
	return err
}
