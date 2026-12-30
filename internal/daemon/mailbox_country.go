package daemon

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/store"
)

func loginBeforeSend(h store.GeoHistory, country string, at time.Time) bool {
	seen, known := h.Countries[country]
	return known && seen >= at.Unix()-geoHistoryMaxAge && !h.NewSince[country].After(at)
}

// A login reader can catch up after the send reader. Keep sends that
// preceded the login, even when both were folded into one day's row.
func reconcileCountrySends(e *store.MailboxEvidence, logins map[string]time.Time) {
	for i := range e.Signals {
		s := &e.Signals[i]
		login, known := logins[s.Key]
		if !known || s.Kind != signalNewCountry || s.Overflow || s.LastSend.Before(login) {
			continue
		}
		// Read any stored marker before clearing it. A corrected row
		// must stay distinct from one written before markers existed.
		c := countryTimes(s)
		n, _ := slices.BinarySearchFunc(c.EarlierSends, login, time.Time.Compare)
		s.LastSend = time.Time{}
		if n > 0 {
			n--
			s.LastSend = c.EarlierSends[n]
		}
		c.EarlierSends = c.EarlierSends[:n]
	}
}

func correctCountryLogin(db *store.DB, user string, h store.GeoHistory) {
	unlock := lockMailResponse(evidenceAddressLock(activeMailBackend.name(), user))
	defer unlock()
	if _, err := db.UpdateMailboxEvidence(user, func(e *store.MailboxEvidence) {
		reconcileCountrySends(e, h.NewSince)
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: mailbox evidence for %s: %v\n", ts(), user, err)
	}
}

// Return the two named rows that supply the bonus, so overflow can keep
// the same evidence the score uses.
func countryPair(rows []store.MailboxSignal) (int, int) {
	for i, from := range rows {
		if from.Kind != signalNewCountry || from.Overflow || from.LastSend.IsZero() {
			continue
		}
		for j, other := range rows {
			if other.Kind == from.Kind && !other.Overflow && other.Key != from.Key && sendNearCountry(from, other) {
				return i, j
			}
		}
	}
	return -1, -1
}

// Each row covers one UTC day. The earliest and latest qualifying sends
// cover both adjacent days, even if a login or webmail extended the row.
func sendNearCountry(from, other store.MailboxSignal) bool {
	firstSend := func(s store.MailboxSignal) time.Time {
		if s.Country != nil && len(s.Country.EarlierSends) > 0 {
			return s.Country.EarlierSends[0]
		}
		return s.LastSend
	}
	first := firstSend(from)
	near := func(at time.Time) bool {
		return !at.IsZero() && (at.Sub(from.LastSend).Abs() <= newCountryPairWindow ||
			at.Sub(first).Abs() <= newCountryPairWindow)
	}
	if other.Country == nil {
		// Older rows have no breakdown. Their sightings count as logins.
		return near(other.First) || near(other.Last) || near(other.LastSend)
	}
	return near(other.Country.FirstLogin) || near(other.Country.LastLogin) ||
		near(firstSend(other)) || near(other.LastSend)
}

// A pair reported under the old scoring rules stays one incident until it
// expires. This never contributes points to a new suspension.
func legacyPairExpiry(e *store.MailboxEvidence) time.Time {
	var until time.Time
	legacy := func(s store.MailboxSignal) bool {
		return s.Kind == signalNewCountry && !s.Overflow && s.Country == nil && s.LastSend.IsZero() &&
			!s.First.After(*e.ReportedAt)
	}
	for i, a := range e.Signals {
		if !legacy(a) {
			continue
		}
		for _, b := range e.Signals[:i] {
			if legacy(b) && a.Key != b.Key && nearbyCountrySightings(a, b) {
				last := a.Last
				if b.Last.Before(last) {
					last = b.Last
				}
				until = maxTime(until, last.Add(mailboxEvidenceTTL))
			}
		}
	}
	return until
}

func countryTimes(row *store.MailboxSignal) *store.MailboxCountry {
	if row.Country == nil {
		// Preserve both ends of a legacy row as login sightings. Only a
		// stored marker can establish the time of a direct send.
		row.Country = &store.MailboxCountry{
			FirstLogin: row.First, LastLogin: row.Last,
		}
	}
	return row.Country
}

func noteCountryEvent(row *store.MailboxSignal, s mailboxSignal) {
	c := countryTimes(row)
	if s.send {
		at := s.at
		if at.After(row.LastSend) {
			at, row.LastSend = row.LastSend, at
		}
		if at.IsZero() || at.Equal(row.LastSend) {
			return
		}
		if i, found := slices.BinarySearchFunc(c.EarlierSends, at, time.Time.Compare); !found {
			c.EarlierSends = slices.Insert(c.EarlierSends, i, at)
			// Use the sender profile's daily set limit. Keep both ends
			// of the day and the most recent times for late logins.
			if len(c.EarlierSends) >= senderMaxDaySet {
				c.EarlierSends = slices.Delete(c.EarlierSends, 1, 2)
			}
		}
	} else if !s.webmailSend {
		if c.FirstLogin.IsZero() || s.at.Before(c.FirstLogin) {
			c.FirstLogin = s.at
		}
		c.LastLogin = maxTime(c.LastLogin, s.at)
	}
}

// A two-letter code bounds the notice history even when the ledger fills.
func rememberGroupedCountry(e *store.MailboxEvidence, s store.MailboxSignal) {
	if s.Kind != signalNewCountry {
		return
	}
	code, ok := geoip.CountryCode(s.Key)
	if !ok {
		return
	}
	if e.GroupedCountries == nil {
		e.GroupedCountries = make(map[string]time.Time)
	}
	e.GroupedCountries[code] = maxTime(e.GroupedCountries[code], s.Last)
}

// Expiry and release can both cut through a day's observations.
func trimCountryEvents(e *store.MailboxEvidence, cutoff time.Time) {
	maps.DeleteFunc(e.GroupedCountries, func(_ string, at time.Time) bool { return at.Before(cutoff) })
	for i := range e.Signals {
		if e.Signals[i].Kind == signalNewCountry {
			trimCountryRow(&e.Signals[i], cutoff)
		}
	}
}

func trimCountryRow(s *store.MailboxSignal, cutoff time.Time) {
	if s.Overflow {
		s.Country, s.LastSend = nil, time.Time{}
		return
	}
	if s.Country == nil && s.LastSend.IsZero() {
		return
	}
	c := countryTimes(s)
	if s.LastSend.Before(cutoff) {
		s.LastSend = time.Time{}
	}
	i, _ := slices.BinarySearchFunc(c.EarlierSends, cutoff, time.Time.Compare)
	c.EarlierSends = c.EarlierSends[i:]
	if c.LastLogin.Before(cutoff) {
		c.LastLogin = time.Time{}
	}
	if c.FirstLogin.Before(cutoff) {
		c.FirstLogin = c.LastLogin
	}
}
