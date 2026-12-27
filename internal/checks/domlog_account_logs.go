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

// spreadSites is how many sites the alert of one spread attack names.
const spreadSites = 10

// spreadKinds are the attacks counted over several logs. A client that claims
// to be a crawler is a flood or a scan under another name, not a kind.
var spreadKinds = []string{
	"http_request_flood", "http_scanner_profile", "http_ua_spoof", "wp_comment_flood",
	"wp_login_bruteforce", "wp_user_enumeration", "xmlrpc_abuse",
}

const spreadNote = "\nSite accounts can write these logs, so CSM blocked nobody."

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
	if len(s.accountLogs) == 0 {
		return nil
	}
	var out []alert.Finding
	perWriter := make(map[string]int)
	keys := sortedKeys(s.accountLogs)
	for _, key := range keys {
		l := s.accountLogs[key]
		alerted := make(map[string]bool)
		for _, f := range emitUnverified(l.stats, cfg) {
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
		sites   []string // the alert names the first ones
		// beside is what stays without the logs of the owner with the most.
		beside int
	}
	spreads := make(map[string][]spread)
	for _, kind := range spreadKinds {
		type part struct {
			*accountLog
			n int
		}
		logs := make(map[string][]part)
		for _, key := range keys {
			l := s.accountLogs[key]
			counts := l.stats.counted(kind)
			alone := s.newUnverified()
			for ip := range counts {
				alone.add(kind, l.stats, ip)
			}
			over := make(map[string]bool)
			for _, f := range emitUnverified(alone, cfg) {
				over[f.SourceIP] = true
			}
			for ip, n := range counts {
				if !over[ip] {
					logs[ip] = append(logs[ip], part{l, n})
				}
			}
		}
		total := s.newUnverified()
		for ip, from := range logs {
			if len(from) > 1 {
				for _, l := range from {
					total.add(kind, l.stats, ip)
				}
			}
		}
		seen := make(map[string]bool)
		for _, f := range emitUnverified(total, cfg) {
			if f.SourceIP == "" {
				continue
			}
			from := logs[f.SourceIP]
			var sites []string
			writers := make(map[string]int)
			all, most := 0, 0
			for _, l := range from {
				sites = append(sites, l.label())
				writers[l.writer] += l.n
				all, most = all+l.n, max(most, writers[l.writer])
			}
			slices.Sort(sites)
			sites = slices.Compact(sites)
			key := "unverified:spread:" + kind + ":" + hashBytes([]byte(f.SourceIP))
			if len(writers) == 1 {
				// One owner can invent any number of clients.
				key = "unverified:spread:" + kind + ":" + from[0].writer
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			f = withoutClient(f)
			f.Domain = ""
			f.Message += " (over " + itoa(len(from)) + " access logs)"
			shown, more := sites, ""
			if len(shown) > spreadSites {
				shown, more = shown[:spreadSites], " (+"+itoa(len(sites)-spreadSites)+" more)"
			}
			f.Details = withNote(f.Details, "Sites: "+strings.Join(shown, ", ")+more+spreadNote)
			f.DedupKey = key
			spreads[kind] = append(spreads[kind], spread{f, sites, all - most})
		}
	}
	for _, kind := range spreadKinds {
		found := spreads[kind]
		// An owner invents clients in its own logs for free. In all others
		// it has to send the requests.
		slices.SortStableFunc(found, func(a, b spread) int { return b.beside - a.beside })
		shown := len(found)
		if shown > accountLogAlertSites {
			shown = accountLogAlertSites - 1
		}
		named := make(map[string]bool)
		for _, sp := range found[:shown] {
			out = append(out, sp.finding)
			for _, site := range sp.sites[:min(len(sp.sites), spreadSites)] {
				named[site] = true
			}
		}
		if shown == len(found) {
			continue
		}
		// Owners that work together can still take every place, so the last
		// alert names each site no other one does.
		unnamed := make(map[string]bool)
		for _, sp := range found {
			for _, site := range sp.sites {
				if !named[site] {
					unnamed[site] = true
				}
			}
		}
		sites := strings.Join(sortedKeys(unnamed), ", ")
		if sites == "" {
			sites = "all named in the other alerts"
		}
		out = append(out, alert.Finding{
			Check:    found[shown].finding.Check,
			Severity: found[shown].finding.Severity,
			Message:  itoa(len(found)-shown) + " more attacks spread over several access logs",
			Details:  "Sites: " + sites + spreadNote,
			DedupKey: "unverified:spread:more:" + kind + ":" + hashBytes([]byte(sites)),
		})
	}
	return out
}

// counted returns, by address, how many records count toward kind.
func (s *domlogStats) counted(kind string) map[string]int {
	switch kind {
	case "wp_login_bruteforce":
		return s.wpLogin
	case "wp_comment_flood":
		return s.commentPosts
	case "xmlrpc_abuse":
		return s.xmlrpc
	case "wp_user_enumeration":
		return s.userEnum
	case "http_request_flood":
		return s.httpReqs
	}
	out := make(map[string]int)
	if kind == "http_ua_spoof" {
		for ip, byAgent := range s.uaCat {
			for agent, n := range byAgent {
				if agent != uaKindBrowser && agent != uaKindClaimedBotPending {
					out[ip] += n
				}
			}
		}
		return out
	}
	maps.Copy(out, s.scannerErr)
	for _, w := range s.scannerWindows {
		for ip, n := range w.scannerErr {
			out[ip] += n
		}
	}
	return out
}

// add counts what o holds of one address toward kind, and nothing else.
func (s *domlogStats) add(kind string, o *domlogStats, ip string) {
	switch kind {
	case "http_ua_spoof":
		s.addTraffic(o, ip, false)
	case "http_request_flood":
		s.addTraffic(o, ip, true)
	case "http_scanner_profile":
		s.scannerWindow(0).addScan(o, ip)
		for n, w := range o.scannerWindows {
			s.scannerWindow(n).addScan(w, ip)
		}
	default:
		s.counted(kind)[ip] += o.counted(kind)[ip]
		s.observe(kind, ip, o.newest[kind][ip], true)
		if kind == "wp_comment_flood" {
			if s.commentSites == nil {
				s.commentSites = make(map[string]map[string]struct{})
			}
			copySet(s.commentSites, o.commentSites, ip)
		}
	}
}

// addTraffic adds the requests of o and where they went. Those of crawlers
// waiting for a DNS answer name a flood or a scan, all others a spoof.
func (s *domlogStats) addTraffic(o *domlogStats, ip string, pending bool) {
	if pending {
		s.httpReqs[ip] += o.httpReqs[ip]
	}
	copySet(s.domains, o.domains, ip)
	if _, ok := s.samples[ip]; !ok {
		s.samples[ip] = o.samples[ip]
	}
	if s.uaCat[ip] == nil {
		s.uaCat[ip] = make(map[uaKind]int)
	}
	for agent, n := range o.uaCat[ip] {
		if (agent == uaKindClaimedBotPending) == pending {
			s.uaCat[ip][agent] += n
		}
	}
}

func (s *domlogStats) addScan(o *domlogStats, ip string) {
	if o.scannerErr[ip] == 0 {
		return
	}
	s.addTraffic(o, ip, true)
	s.scannerErr[ip] += o.scannerErr[ip]
	s.scannerReqs[ip] += o.scannerReqs[ip]
	copySet(s.scannerPaths, o.scannerPaths, ip)
	if _, ok := s.scannerSamples[ip]; !ok {
		s.scannerSamples[ip] = o.scannerSamples[ip]
	}
	s.trackScannerTime(ip, o.scannerTimes[ip].first)
	s.trackScannerTime(ip, o.scannerTimes[ip].last)
}

func copySet(to, from map[string]map[string]struct{}, ip string) {
	if to[ip] == nil {
		to[ip] = make(map[string]struct{})
	}
	maps.Copy(to[ip], from[ip])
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
