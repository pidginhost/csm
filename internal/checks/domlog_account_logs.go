package checks

import (
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// accountLogAlertSites bounds the alerts of one check for the logs of one
// owner, which can create any number of them, and for attacks spread over
// several logs, which owners can invent.
const accountLogAlertSites = 10

// accountLog is a site's logs that an account can write. Whoever writes one
// can invent every line of it, so its counts stay apart from all others.
type accountLog struct {
	writer string
	domain string // empty when the log's name holds none
	path   string // the first log read
	stats  *domlogStats
}

func (l *accountLog) label() string {
	if l.domain != "" {
		return l.domain
	}
	return fmt.Sprintf("%q", l.path)
}

// accountLogWriter names who can write a log an account can write: the owning
// account, or the file alone when the mode opens another user's file.
func accountLogWriter(info os.FileInfo, path string, firstUID uint32) string {
	if uid, _, ok := sensitiveFileOwnership(info); ok && accountID(uid, os.Geteuid(), firstUID) {
		return fmt.Sprintf("uid:%d", uid)
	}
	return "file:" + path
}

// accountLogFor returns the counters of the log rec was read from.
func (s *domlogStats) accountLogFor(rec accessLogRecord) *accountLog {
	site := rec.Domain
	if site == "" {
		site = rec.path
	}
	key := rec.writer + ":" + site
	l := s.accountLogs[key]
	if l == nil {
		l = &accountLog{writer: rec.writer, domain: rec.Domain, path: rec.path, stats: s.newUnverified()}
		if s.accountLogs == nil {
			s.accountLogs = make(map[string]*accountLog)
			s.accountTotal = s.newUnverified()
		}
		l.stats.accountLog = true
		if s.callers != nil {
			l.stats.callers = &webshellCallers{docroots: s.callers.docroots, flagged: s.callers.flagged, invented: true}
		}
		s.accountLogs[key] = l
	}
	return l
}

// emitAccountLogs returns, without an address, one alert per check and site
// and the attacks that show only over several logs.
func (s *domlogStats) emitAccountLogs(cfg *config.Config) []alert.Finding {
	if s.accountTotal == nil {
		return nil
	}
	var out []alert.Finding
	perWriter := make(map[string]int)
	overLimit := make(map[string]bool)
	keys := sortedKeys(s.accountLogs)
	for _, key := range keys {
		l := s.accountLogs[key]
		alerted := make(map[string]bool)
		for _, f := range emitUnverified(l.stats, cfg) {
			overLimit[key+":"+f.Check+":"+f.SourceIP] = true
			if alerted[f.Check] || perWriter[f.Check+":"+l.writer] >= accountLogAlertSites {
				continue
			}
			alerted[f.Check] = true
			perWriter[f.Check+":"+l.writer]++
			f = withoutClient(f)
			f.Domain = l.domain
			f.Message += " (access log of " + l.label() + ")"
			f.Details = withNote(f.Details, fmt.Sprintf("A site account can write this log, so CSM blocked nobody: %q", l.path))
			f.DedupKey = "unverified:log:" + key
			out = append(out, f)
		}
	}

	// A client can stay below the limits of every single log. Logs that show
	// it over the limit do not count here: their writer may have added it to
	// make this alert look like a repeat of its own.
	type spread struct {
		finding alert.Finding
		writers int
	}
	spreads := make(map[string][]spread)
	seen := make(map[string]bool)
	for _, f := range emitUnverified(s.accountTotal, cfg) {
		var sites []string
		writers := make(map[string]bool)
		for _, key := range keys {
			l := s.accountLogs[key]
			if f.SourceIP == "" || !l.stats.contributed(f.Check, f.SourceIP) || overLimit[key+":"+f.Check+":"+f.SourceIP] {
				continue
			}
			sites = append(sites, l.label())
			writers[l.writer] = true
		}
		if len(sites) < 2 {
			continue
		}
		logs := itoa(len(sites))
		slices.Sort(sites)
		sites = slices.Compact(sites)
		key := "unverified:spread:" + hashBytes([]byte(f.SourceIP))
		if len(writers) == 1 {
			// One owner can invent any number of clients.
			key = "unverified:spread:" + sortedKeys(writers)[0]
		}
		if seen[f.Check+key] {
			continue
		}
		seen[f.Check+key] = true
		f = withoutClient(f)
		f.Domain = ""
		f.Message += " (over " + logs + " access logs)"
		shown, more := sites, ""
		if len(shown) > 10 {
			shown, more = shown[:10], " (+"+itoa(len(sites)-10)+" more)"
		}
		f.Details = withNote(f.Details, "Sites: "+strings.Join(shown, ", ")+more+"\nSite accounts can write these logs, so CSM blocked nobody.")
		f.DedupKey = key
		spreads[f.Check] = append(spreads[f.Check], spread{f, len(writers)})
	}
	for _, check := range sortedKeys(spreads) {
		found := spreads[check]
		// Accounts working together can invent clients too, but not more
		// owners than they are.
		slices.SortStableFunc(found, func(a, b spread) int { return b.writers - a.writers })
		for _, sp := range found[:min(len(found), accountLogAlertSites)] {
			out = append(out, sp.finding)
		}
	}
	return out
}

// contributed reports whether any record of ip counted toward check.
func (s *domlogStats) contributed(check, ip string) bool {
	if _, ok := s.newest[check][ip]; ok {
		return true
	}
	// These two are recorded by kind of user agent.
	for kind := range s.uaCat[ip] {
		if check == "http_claimed_bot_unverified" && kind == uaKindClaimedBotPending ||
			check == "http_ua_spoof" && kind != uaKindBrowser && kind != uaKindClaimedBotPending {
			return true
		}
	}
	for _, w := range s.scannerWindows {
		if w.contributed(check, ip) {
			return true
		}
	}
	return false
}

// emitUnverified returns, by address, the findings of counters whose
// addresses may be anyone's.
func emitUnverified(u *domlogStats, cfg *config.Config) []alert.Finding {
	loopback := func(ip string) bool { return net.ParseIP(ip).IsLoopback() }
	// The server's own crawlers and cron jobs use loopback, so request volume
	// and unusual user agents say nothing there. An attack tool names itself.
	for ip, byKind := range u.uaCat {
		if loopback(ip) {
			maps.DeleteFunc(byKind, func(kind uaKind, _ int) bool { return kind != uaKindKnownScanner })
		}
	}
	out := slices.DeleteFunc(u.emit(cfg), func(f alert.Finding) bool {
		return loopback(f.SourceIP) && (f.Check == "http_request_flood" || f.Check == "http_claimed_bot_unverified")
	})
	slices.SortFunc(out, func(a, b alert.Finding) int { return strings.Compare(a.Check+a.SourceIP, b.Check+b.SourceIP) })
	return out
}

// withNote ends the details of an alert from an account's log. How many logs
// the whole scan read says nothing about it.
func withNote(details, note string) string {
	if details == "" || details == legacyDomlogDetails {
		return note
	}
	return strings.TrimSuffix(details, "\n") + "\n" + note
}

// withoutClient keeps what f says happened. The alert carries no address,
// attribution or observation.
func withoutClient(f alert.Finding) alert.Finding {
	if f.SourceIP != "" {
		f.Message = strings.Replace(f.Message, f.SourceIP, "an unverified client", 1)
	}
	return alert.Finding{
		Check:    f.Check,
		Severity: f.Severity,
		Domain:   f.Domain,
		Message:  f.Message,
		Details:  f.Details,
	}
}
