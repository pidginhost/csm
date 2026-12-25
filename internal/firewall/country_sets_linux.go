package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/nftables"

	"github.com/pidginhost/csm/internal/geoip"
)

// Two thousand IPv6 intervals take about 128 KiB, below the default socket
// buffer even if the kernel refuses our request to enlarge it.
const countryBatchRanges = 2000

type countryFill struct {
	set      *nftables.Set
	prefixes []netip.Prefix
}

func (f *countryFill) read(dir, code string, ipv6 bool) error {
	file := code + ".cidr"
	if ipv6 {
		file += "6"
	}
	// #nosec G304 -- two-letter code under the operator's list directory.
	data, err := os.ReadFile(filepath.Join(dir, file))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	f.prefixes = slices.AppendSeq(f.prefixes, countryPrefixes(data, ipv6))
	return nil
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

func (e *Engine) readCountryLists() ([]countryFill, error) {
	dir := e.countryDBDir()
	fills := []countryFill{{set: e.setCountry}}
	if e.setCountry6 != nil {
		fills = append(fills, countryFill{set: e.setCountry6})
	}
	seen := make(map[string]bool)
	var missing []string
	var problems []error
	for _, raw := range e.cfg.CountryBlock {
		code, ok := geoip.CountryCode(raw)
		if !ok || seen[code] {
			continue
		}
		seen[code] = true
		before := len(fills[0].prefixes)
		for i := range fills {
			if err := fills[i].read(dir, code, i == 1); err != nil {
				problems = append(problems, err)
			}
		}
		if len(fills[0].prefixes) == before {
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
	return fills, errors.Join(problems...)
}

func (e *Engine) loadInitialCountrySetsLocked() {
	if err := e.loadCountrySetsLocked(false); err != nil {
		fmt.Fprintf(os.Stderr, "firewall: country blocking is incomplete: %v\n", err)
	}
}

// A private connection discards an unsent FlushSet on a queue error. On a
// refresh, keep the live sets if we could not read a file. On initial load,
// install every available country even if another file was unreadable.
func (e *Engine) loadCountrySetsLocked(replace bool) error {
	if e.setCountry == nil {
		return nil
	}
	fills, readErr := e.readCountryLists()
	if replace && readErr != nil {
		return readErr
	}
	conn, err := newLifecycleConn(e)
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
			if room == 0 {
				if err := conn.Flush(); err != nil {
					return fmt.Errorf("loading %s: %w", f.set.Name, err)
				}
				room = countryBatchRanges
			}
		}
	}
	if err := conn.Flush(); err != nil {
		return errors.Join(readErr, err)
	}
	fmt.Fprintf(os.Stderr, "firewall: loaded %d IPv4 and %d IPv6 country block ranges for %v\n", loaded[0], loaded[1], e.cfg.CountryBlock)
	return readErr
}

// RefreshCountrySets loads the country lists again into the running firewall.
func (e *Engine) RefreshCountrySets() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.setCountry == nil {
		return nil
	}
	if err := e.lifecycleReadyLocked(); err != nil {
		return err
	}
	return e.loadCountrySetsLocked(true)
}
