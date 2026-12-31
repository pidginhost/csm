package daemon

import (
	"strings"
	"sync/atomic"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/geoip"
)

// daemonGeoIPDB is a package-level pointer to the GeoIP database, set once
// during daemon init and read by log watcher handlers for country filtering.
var daemonGeoIPDB atomic.Pointer[geoip.DB]

// setGeoIPDB stores the GeoIP database for daemon-wide use and wires the
// ASN resolver the bad_asn_outbound detector uses. Clearing the DB (nil)
// disables ASN classification.
func setGeoIPDB(db *geoip.DB) {
	daemonGeoIPDB.Store(db)
	if db == nil {
		checks.SetASNLookup(nil)
		return
	}
	checks.SetASNBatchResolver(func(ips []string) []checks.ASNAnswer {
		answers := make([]checks.ASNAnswer, len(ips))
		if !db.HasASN() {
			return answers
		}
		infos := db.LookupAll(ips)
		interrupted := db.Interrupted()
		for i, info := range infos {
			if info.Unavailable {
				answers[i].Interrupted = interrupted
			} else {
				answers[i].ASN, answers[i].Org = info.ASN, info.ASOrg
			}
		}
		return answers
	})
}

// getGeoIPDB returns the daemon's GeoIP database, or nil.
func getGeoIPDB() *geoip.DB {
	return daemonGeoIPDB.Load()
}

func (d *Daemon) closeGeoIP() {
	d.geoipMu.Lock()
	defer d.geoipMu.Unlock()
	if d.geoipDB == nil {
		return
	}
	if getGeoIPDB() == d.geoipDB {
		setGeoIPDB(nil)
	}
	if d.webServer != nil {
		d.webServer.SetGeoIPDB(nil)
	}
	d.geoipDB.Close()
	d.geoipDB = nil
}

// isTrustedCountry checks if an IP's country is in the trusted list.
// Returns false if GeoIP is unavailable or country can't be resolved.
func isTrustedCountry(ip string, trustedCountries []string) bool {
	if len(trustedCountries) == 0 {
		return false
	}
	db := getGeoIPDB()
	if db == nil {
		return false
	}
	info := db.Lookup(ip)
	if info.Country == "" {
		return false
	}
	for _, tc := range trustedCountries {
		if strings.EqualFold(info.Country, tc) {
			return true
		}
	}
	return false
}
