package daemon

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/store"
)

const (
	geoHistoryMaxAge  = 30 * 24 * 60 * 60 // 30 days in seconds
	geoMinLoginCount  = 5                 // minimum logins before alerting on new country
	geoAlertCooldownH = 24                // hours between alerts per account
)

// geoLookup resolves an IP through the daemon's GeoIP database, returning an
// empty Info when no database is loaded. A variable so tests can drive the geo
// detector without an mmdb file.
var geoLookup = func(ip string) geoip.Info { return getGeoIPDB().Lookup(ip) }

var geoLookupAll = func(ips []string) []geoip.Info { return getGeoIPDB().LookupAll(ips) }

// parseDovecotLogLine handles Dovecot login lines from /var/log/maillog.
// It tracks per-mailbox login countries and alerts on new-country logins.
func parseDovecotLogLine(line string, cfg *config.Config, trusted bool) []alert.Finding {
	// Only process successful login lines. dovecotLoginSucceeded accepts both
	// the classic "Login: user=<" and the production "Logged in: user=<"
	// formats so this detector is not silently dead on whichever one the host
	// emits.
	if !dovecotLoginSucceeded(line) {
		return nil
	}

	user, ip := parseDovecotLoginFields(line)
	if user == "" || ip == "" {
		return nil
	}
	return observeMailboxLoginGeo(cfg, user, ip, customerLoginTime(line, logNow()), false, trusted)
}

// unverifiedGeoAlerts holds when each mailbox last had a suspicious-geo
// alert from a line any local user could have written. Only a mailbox with
// recorded logins can have one.
var unverifiedGeoAlerts = struct {
	mu sync.Mutex
	at map[string]time.Time
}{at: make(map[string]time.Time)}

// webmailLogin reads a webmail login from a session_log line. A session a
// reseller opened or the panel created through the API does not locate
// the mailbox owner.
func webmailLogin(line string) (user, ip string, at time.Time, ok bool) {
	r, ok := checks.ParseSessionRecord(line)
	if !ok || r.Service != "webmaild" || r.Event != "NEW" || r.CreatedByAPI() || r.Attr("possessed") == "1" {
		return "", "", time.Time{}, false
	}
	addr, ok := r.ClientAddr()
	if !ok {
		return "", "", time.Time{}, false
	}
	return r.Account, addr.String(), r.At, true
}

// observeMailboxLoginGeo records a mailbox login's country. A country new
// for the mailbox is compromise evidence and a summary-class
// email_suspicious_geo finding. A webmail login is also kept as the
// mailbox's last one, so the loopback sends webmail makes can be placed. A
// login through a network that hides the country counts as a login, and its
// first use is an email_unlocated_network notice.
func observeMailboxLoginGeo(cfg *config.Config, user, ip string, at time.Time, webmail, record bool) []alert.Finding {
	if store.Global() == nil {
		return nil
	}
	var info geoip.Info
	var network string
	if !skipSourceAddress(ip) && !isInfraIPDaemon(ip, cfg.InfraIPs) {
		info, network = mailboxLocation(ip)
	}
	return judgeMailboxLogin(cfg, mailboxLogin{user: user, ip: ip, at: at, webmail: webmail, record: record}, info, network)
}

// mailboxLogin is one login to judge. noticeOnly marks one read too late to be
// evidence.
type mailboxLogin struct {
	user, ip                    string
	at                          time.Time
	webmail, record, noticeOnly bool
}

func judgeMailboxLogin(cfg *config.Config, l mailboxLogin, info geoip.Info, network string) []alert.Finding {
	db := store.Global()
	if db == nil {
		return nil
	}
	user, ip, at, webmail, record := l.user, l.ip, l.at, l.webmail, l.record
	country := info.Country
	now := logNow()
	if at.After(now) {
		at = now
	}
	if info.Unavailable {
		if !record {
			return nil
		}
		if !at.IsZero() {
			unplacedLogins.add(user, ip, at, webmail)
		}
		// Invalidate an existing origin without creating empty history.
		if !webmail {
			return nil
		}
		if h, _ := db.GetGeoHistory(user); h.Webmail == nil {
			return nil
		}
	}
	if country == "" && !webmail && network == "" {
		return nil
	}
	if at.IsZero() {
		at, country, network = now, "", ""
	}
	trusted := countryTrusted(country, cfg.Suppressions.TrustedCountries)
	var novel, earlier, firstUse bool
	apply := db.UpdateGeoLogin
	if !record {
		// A line any local user could have written gets the verdict the
		// history gives, but changes nothing and counts as no evidence.
		apply = func(account string, now time.Time, cooldown time.Duration, update func(*store.GeoHistory) bool) (store.GeoLoginResult, error) {
			h, _ := db.GetGeoHistory(account)
			if !update(&h) {
				return store.GeoLoginResult{History: h}, nil
			}
			// Its own cooldown: sharing the recorded one would let a forged
			// line silence a real alert, and none would let it flood them.
			key := store.MailboxEvidenceKey(account)
			unverifiedGeoAlerts.mu.Lock()
			defer unverifiedGeoAlerts.mu.Unlock()
			if now.Sub(unverifiedGeoAlerts.at[key]) < cooldown {
				return store.GeoLoginResult{History: h}, nil
			}
			unverifiedGeoAlerts.at[key] = now
			return store.GeoLoginResult{History: h, Notify: true}, nil
		}
	}
	result, err := apply(user, now, geoAlertCooldownH*time.Hour, func(h *store.GeoHistory) bool {
		if country != "" {
			h.Countries = pruneOldCountries(h.Countries, at.Unix(), geoHistoryMaxAge)
			for c := range h.NewSince {
				if _, ok := h.Countries[c]; !ok {
					delete(h.NewSince, c)
				}
			}
			seenAt, known := h.Countries[country]
			h.Countries[country] = max(seenAt, at.Unix())
			h.LoginCount++
			novel = !trusted && !known && h.LoginCount >= geoMinLoginCount
			earlier = at.Before(h.NewSince[country])
			if novel || earlier {
				if h.NewSince == nil {
					h.NewSince = make(map[string]time.Time)
				}
				h.NewSince[country] = at
			}
		} else if network != "" {
			h.LoginCount++
			firstUse = noteNetwork(h, network, at)
		}
		// A newer unlocated session invalidates the last webmail origin.
		if webmail && (h.Webmail == nil || !at.Before(h.Webmail.At)) {
			if info.Unavailable {
				h.Webmail = nil
			} else if !unplacedLogins.superseded(user, ip, at) {
				h.Webmail = &store.WebmailLogin{IP: ip, Country: country, At: at, New: novel}
			}
		}
		return novel
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: failed to record geo login for %s: %v\n", ts(), user, err)
		return nil
	}
	if record && firstUse {
		return unlocatedNetworkFinding(user, ip, network, "login")
	}
	if record && earlier {
		correctCountryLogin(db, user, result.History)
	}
	if !novel || !record && !result.Notify {
		return nil
	}
	countryName := info.CountryName
	if countryName == "" {
		countryName = country
	}
	via := "email"
	if webmail {
		via = "webmail"
	}
	history := result.History

	// Build "previously seen" country list
	var knownCountries []string
	for c := range history.Countries {
		if c != country {
			knownCountries = append(knownCountries, c)
		}
	}
	previousList := "none"
	if len(knownCountries) > 0 {
		previousList = strings.Join(knownCountries, ", ")
	}

	mailbox, domain, _ := splitMailAccount(user)
	tenant := mailAccountOwner(user)
	finding := alert.Finding{
		Severity: alert.High,
		Check:    "email_suspicious_geo",
		Message: fmt.Sprintf("Suspicious %s login for %s from %s (%s) - previously seen: %s",
			via, user, countryName, ip, previousList),
		Details: fmt.Sprintf("Country: %s (%s)\nIP: %s\nLogin count: %d\nPreviously seen countries: %s",
			country, countryName, ip, history.LoginCount, previousList),
		SourceIP:  ip,
		Mailbox:   mailbox,
		Domain:    domain,
		TenantID:  tenant,
		Timestamp: now,
	}
	if !record {
		return []alert.Finding{finding}
	}
	return observeMailboxSignal(cfg, user, mailboxSignal{
		kind: signalNewCountry, key: country, at: at, noticeOnly: l.noticeOnly, summary: finding,
		detail: fmt.Sprintf("%s login from %s (%s)", via, countryName, ip),
	})
}

// parseDovecotLoginFields extracts user and remote IP from a Dovecot login line.
// Expected format: "... Login: user=<user@example.com>, ... rip=203.0.113.5, ..."
func parseDovecotLoginFields(line string) (user, ip string) {
	user, _ = checks.DovecotLoginFields(line)
	ip = checks.DovecotRemoteIP(line)
	if user == "" || ip == "" {
		return "", ""
	}
	return user, ip
}

// skipSourceAddress reports whether a log's source address is loopback,
// private or does not parse: such a source is never tracked or blocked.
func skipSourceAddress(ip string) bool {
	private, valid := netutil.PrivateOrLoopback(ip)
	return private || !valid
}

// pruneOldCountries removes country entries older than maxAge seconds.
func pruneOldCountries(countries map[string]int64, now, maxAge int64) map[string]int64 {
	pruned := make(map[string]int64, len(countries))
	cutoff := now - maxAge
	for c, ts := range countries {
		if ts >= cutoff {
			pruned[c] = ts
		}
	}
	return pruned
}
