package firewall

import (
	"fmt"
	"os"
	"strings"

	"github.com/google/nftables"
)

// countryBatchElements bounds the country range boundaries sent in one
// netlink transaction. The socket buffer limits a transaction, and one that
// does not fit fails as a whole, with every rule in it.
const countryBatchElements = 100_000

type countryFill struct {
	set      *nftables.Set
	elements []nftables.SetElement
}

// readCountryLists reads the lists of the blocked countries for the sets that
// exist, and names the countries without one: nothing is blocked for those.
func (e *Engine) readCountryLists() []countryFill {
	if e.setCountry == nil {
		return nil
	}
	dir := e.countryDBDir()
	if missing := MissingCountryLists(e.cfg, dir); len(missing) > 0 {
		fmt.Fprintf(os.Stderr, "firewall: no country list for %s in %s, so nothing is blocked for them; run csm firewall update-geoip\n",
			strings.Join(missing, ", "), dir)
	}
	var v4, v6 []nftables.SetElement
	for _, code := range e.cfg.CountryBlock {
		v4 = append(v4, loadCountryCIDRs(dir, code)...)
		if e.setCountry6 != nil {
			v6 = append(v6, loadCountryCIDRs6(dir, code)...)
		}
	}
	fmt.Fprintf(os.Stderr, "firewall: loading %d IPv4 and %d IPv6 country block ranges for %v\n", len(v4)/2, len(v6)/2, e.cfg.CountryBlock)
	fills := []countryFill{{e.setCountry, normalizeIntervalElements(v4)}}
	if e.setCountry6 != nil {
		fills = append(fills, countryFill{e.setCountry6, normalizeIntervalElements(v6)})
	}
	return fills
}

// queueCountryElements adds what one transaction carries to the current batch
// and returns the rest.
func (e *Engine) queueCountryElements(fills []countryFill) (rest []countryFill, err error) {
	room := countryBatchElements
	for _, f := range fills {
		n := min(len(f.elements), room)
		if err := e.addElementsChunked(f.set, f.elements[:n]); err != nil {
			return nil, err
		}
		room -= n
		if n < len(f.elements) {
			rest = append(rest, countryFill{f.set, f.elements[n:]})
		}
	}
	return rest, nil
}

// addCountryElements adds ranges in transactions of their own.
func (e *Engine) addCountryElements(rest []countryFill) error {
	for len(rest) > 0 {
		var err error
		if rest, err = e.queueCountryElements(rest); err != nil {
			return err
		}
		if err := e.conn.Flush(); err != nil {
			return fmt.Errorf("adding country ranges: %w", err)
		}
	}
	return nil
}

// RefreshCountrySets loads the country lists again into the running firewall.
func (e *Engine) RefreshCountrySets() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.lifecycleReadyLocked(); err != nil {
		return err
	}
	fills := e.readCountryLists()
	if len(fills) == 0 {
		return nil
	}
	for _, f := range fills {
		e.conn.FlushSet(f.set)
	}
	rest, err := e.queueCountryElements(fills)
	if err != nil {
		return err
	}
	if err := e.conn.Flush(); err != nil {
		return fmt.Errorf("refreshing country sets: %w", err)
	}
	return e.addCountryElements(rest)
}
