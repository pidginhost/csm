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
// owner, which can create any number of them.
const accountLogAlertSites = 10

// accountLog is a site's logs that an account can write. Whoever writes one
// can invent every line of it, so its counts stay apart from all others.
type accountLog struct {
	writer string
	site   string // the domain, or the path when the name holds none
	path   string // the first log read
	stats  *domlogStats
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
		l = &accountLog{writer: rec.writer, site: site, path: rec.path, stats: s.newUnverified()}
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

// emitAccountLogs returns one alert per check and site, without an address.
func (s *domlogStats) emitAccountLogs(cfg *config.Config) []alert.Finding {
	var out []alert.Finding
	alerted := make(map[string]bool)
	perWriter := make(map[string]int)
	add := func(key string, f alert.Finding, others string) {
		l := s.accountLogs[key]
		if alerted[f.Check+":"+key] || perWriter[f.Check+":"+l.writer] >= accountLogAlertSites {
			return
		}
		alerted[f.Check+":"+key] = true
		perWriter[f.Check+":"+l.writer]++
		f = withoutClient(f)
		if l.site == l.path {
			f.Message += fmt.Sprintf(" (access log %q%s)", l.path, others)
		} else {
			f.Domain = l.site
			f.Message += " (access log of " + l.site + others + ")"
		}
		if f.Details == legacyDomlogDetails {
			f.Details = ""
		}
		f.Details = strings.TrimLeft(f.Details+fmt.Sprintf("\nA site account can write this log, so CSM blocked nobody: %q", l.path), "\n")
		f.DedupKey = "unverified:log:" + key
		out = append(out, f)
	}

	single := make(map[string]bool)
	keys := sortedKeys(s.accountLogs)
	for _, key := range keys {
		for _, f := range emitUnverified(s.accountLogs[key].stats, cfg) {
			single[f.Check+":"+f.SourceIP] = true
			add(key, f, "")
		}
	}
	if s.accountTotal == nil {
		return out
	}
	// A client can also stay below the limits of every single log.
	for _, f := range emitUnverified(s.accountTotal, cfg) {
		if f.SourceIP == "" || single[f.Check+":"+f.SourceIP] {
			continue
		}
		for _, key := range keys {
			if s.accountLogs[key].stats.contributed(f.Check, f.SourceIP) {
				add(key, f, " and others")
			}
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
