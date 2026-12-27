package checks

import (
	"cmp"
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

const spreadNote = "\nSite accounts can write at least one of these logs, so CSM blocked nobody."

// anyAge marks the sites of an attack whatever the time of the requests.
const anyAge = "any age: "

// accountLog is a site's logs that an account can write. Whoever writes one
// can invent every line of it, so its counts stay apart from all others.
type accountLog struct {
	writer string // empty for the server's own logs, all in one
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

// sites names where the requests of ip that count toward kind went.
func (l *accountLog) sites(kind, ip string) []string {
	if l.writer != "" {
		return []string{l.label()}
	}
	found := make(map[string]bool)
	add := func(domain string) {
		if domain == "" {
			domain = "a site the server's log does not name"
		}
		found[domain] = true
	}
	switch kind {
	case "http_scanner_profile":
		for domain := range l.stats.scannerDomainErr[ip] {
			add(domain)
		}
		for _, w := range l.stats.scannerWindows {
			for domain := range w.scannerDomainErr[ip] {
				add(domain)
			}
		}
	case "wp_comment_flood":
		for domain := range l.stats.commentSites[ip] {
			add(domain)
		}
	default:
		for _, check := range []string{kind, anyAge + kind} {
			for domain := range l.stats.abuseDomains[check][ip] {
				add(domain)
			}
		}
	}
	if len(found) == 0 {
		add("")
	}
	return sortedKeys(found)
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

	for _, kind := range spreadKinds {
		out = append(out, s.emitSpread(kind, keys, cfg)...)
	}
	return out
}

// emitSpread returns the attacks of one kind that show only over several
// logs, the server's own included. Logs that show the client over the limit do
// not count here: their writer may have added it to make this alert look like a
// repeat of its own.
func (s *domlogStats) emitSpread(kind string, keys []string, cfg *config.Config) []alert.Finding {
	var sources []*accountLog
	for _, key := range keys {
		sources = append(sources, s.accountLogs[key])
	}
	// The server's logs come last: a central one can hold copies.
	sources = append(sources, &accountLog{stats: s})
	if s.unverified != nil {
		sources = append(sources, &accountLog{stats: s.unverified})
	}
	logs := make(map[string][]spreadPart)
	for _, l := range sources {
		counts := make(map[string]int)
		for ip, n := range l.stats.counted(kind) {
			if l.writer != "" || logs[ip] != nil {
				counts[ip] = n
			}
		}
		alone := s.newUnverified()
		for ip, n := range counts {
			alone.add(kind, ip, cfg, []spreadPart{{l, n}})
		}
		over := make(map[string]bool)
		for _, f := range emitUnverified(alone, cfg) {
			over[f.SourceIP] = true
		}
		for ip, n := range counts {
			if !over[ip] {
				logs[ip] = append(logs[ip], spreadPart{l, n})
			}
		}
	}
	total := s.newUnverified()
	for ip, from := range logs {
		if len(from) > 1 {
			logs[ip] = total.add(kind, ip, cfg, from)
		}
	}

	type spread struct {
		finding alert.Finding
		sites   []string // the alert names the first ones
		owner   string   // set when one owner writes all logs
		// all is the size, beside what stays of it without the logs of the
		// owner with the most.
		all, beside int
	}
	var found []spread
	for _, f := range emitUnverified(total, cfg) {
		if f.SourceIP == "" {
			continue
		}
		from := logs[f.SourceIP]
		sp := spread{}
		writers := make(map[string]int)
		most, read := 0, 0
		for _, l := range from {
			sites := l.sites(kind, f.SourceIP)
			sp.sites = append(sp.sites, sites...)
			read += len(sites)
			sp.all += l.n
			if l.writer != "" {
				writers[l.writer] += l.n
				most = max(most, writers[l.writer])
			}
		}
		sp.beside = sp.all - most
		slices.Sort(sp.sites)
		sp.sites = slices.Compact(sp.sites)
		id := f.SourceIP
		if sp.beside == 0 {
			// One owner can invent any number of clients.
			sp.owner = from[0].writer
			id = sp.owner + strings.Join(sp.sites, ",")
		}
		f = withoutClient(f)
		f.Domain = ""
		if kind == "wp_comment_flood" {
			f.Details = "" // The same sites.
		}
		f.Message += " (over " + itoa(read) + " access logs)"
		shown, more := sp.sites, ""
		if len(shown) > spreadSites {
			shown, more = shown[:spreadSites], " (+"+itoa(len(sp.sites)-spreadSites)+" more)"
		}
		f.Details = withNote(f.Details, "Sites: "+strings.Join(shown, ", ")+more+spreadNote)
		f.DedupKey = "unverified:spread:" + kind + ":" + hashBytes([]byte(id))
		sp.finding = f
		found = append(found, sp)
	}

	// An owner invents clients in its own logs for free. In all others it has
	// to send the requests.
	slices.SortStableFunc(found, func(a, b spread) int { return cmp.Or(b.beside-a.beside, b.all-a.all) })
	var shown, rest []spread
	owners := make(map[string]bool)
	for _, sp := range found {
		if sp.owner != "" && owners[sp.owner] {
			rest = append(rest, sp)
			continue
		}
		owners[sp.owner] = true
		shown = append(shown, sp)
	}
	if len(shown)+min(len(rest), 1) > accountLogAlertSites {
		rest = append(rest, shown[accountLogAlertSites-1:]...)
		shown = shown[:accountLogAlertSites-1]
	}
	var out []alert.Finding
	named := make(map[string]bool)
	for _, sp := range shown {
		out = append(out, sp.finding)
		for _, site := range sp.sites[:min(len(sp.sites), spreadSites)] {
			named[site] = true
		}
	}
	if len(rest) == 0 {
		return out
	}
	// Owners that work together can still take every place, so the last alert
	// names each site no other one does.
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
	attacks := " more attacks"
	if len(rest) == 1 {
		attacks = " more attack"
	}
	return append(out, alert.Finding{
		Check:    rest[0].finding.Check,
		Severity: rest[0].finding.Severity,
		Message:  itoa(len(rest)) + attacks + " spread over several access logs",
		Details:  "Sites: " + sites + spreadNote,
		DedupKey: "unverified:spread:more:" + kind + ":" + hashBytes([]byte(sites)),
	})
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
	// Logs without errors are listed too: they tell a visitor from a scanner.
	for ip := range s.scannerReqs {
		out[ip] = s.scannerErr[ip]
	}
	for _, w := range s.scannerWindows {
		for ip := range w.scannerReqs {
			out[ip] += w.scannerErr[ip]
		}
	}
	return out
}

// spreadPart is one log that counts toward an attack of one address, with
// the number of its requests that do.
type spreadPart struct {
	*accountLog
	n int
}

// add counts what from holds of one address toward kind, and nothing else. It
// returns the logs it counted.
func (s *domlogStats) add(kind, ip string, cfg *config.Config, from []spreadPart) []spreadPart {
	if kind == "http_scanner_profile" {
		return s.addScans(ip, cfg, from)
	}
	for _, l := range from {
		o := l.stats
		switch kind {
		case "http_ua_spoof":
			s.addTraffic(o, ip, false)
		case "http_request_flood":
			s.addTraffic(o, ip, true)
		case "wp_comment_flood":
			// Two logs of one site can hold copies of the same posts.
			for _, post := range o.comments[ip] {
				s.countComment(post)
			}
		default:
			s.counted(kind)[ip] += l.n
			s.observe(kind, ip, o.newest[kind][ip], true)
		}
	}
	return from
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

// addScans adds, in each window that shows a scan, the owners whose logs count
// toward it. Errors above the limit, of owners at the limit by themselves and
// of the server's logs, make up for the successful requests of an owner below
// it. The requests, paths and owners a scan needs are each taken from where
// they cost least, so a log an owner adds can only lower the cost: it cannot
// use up what the logs of others need. When most owners show an ordinary
// visitor, it is one, but one owner may have invented that. Nobody invents
// requests in the server's own logs.
func (s *domlogStats) addScans(ip string, cfg *config.Config, from []spreadPart) []spreadPart {
	type owner struct {
		errs, reqs int
		cost       int // errors missing to the limit, in hundredths
		paths      map[string]struct{}
		logs       []int
		stats      []*domlogStats
	}
	windows := make(map[int]map[string]*owner)
	collect := func(n, i int, o *domlogStats) {
		if o.scannerReqs[ip] == 0 {
			return
		}
		if windows[n] == nil {
			windows[n] = make(map[string]*owner)
		}
		w := windows[n][from[i].writer]
		if w == nil {
			w = &owner{paths: make(map[string]struct{})}
			windows[n][from[i].writer] = w
		}
		w.errs, w.reqs = w.errs+o.scannerErr[ip], w.reqs+o.scannerReqs[ip]
		maps.Copy(w.paths, o.scannerPaths[ip])
		w.logs, w.stats = append(w.logs, i), append(w.stats, o)
	}
	for i, l := range from {
		// Window zero holds the current requests of an address reported before.
		collect(0, i, l.stats)
		for n, w := range l.stats.scannerWindows {
			collect(n, i, w)
		}
	}
	minReq, pct, minPaths, _ := s.scannerThresholds(cfg)
	counted := make(map[int]bool)
	for n, byName := range windows {
		var scanned []*owner
		spare := 0
		for _, name := range sortedKeys(byName) {
			o := byName[name]
			if left := o.errs*100 - o.reqs*pct; name == "" || left >= 0 {
				spare += left
			} else {
				o.cost = -left
			}
			scanned = append(scanned, o)
		}
		scanned = slices.DeleteFunc(scanned, func(o *owner) bool { return o.cost > spare })
		// affordable reports whether spare pays for need units. An owner's
		// units cost the same; add returns how many of them are new.
		affordable := func(need int, units, add func(*owner) int) bool {
			slices.SortStableFunc(scanned, func(a, b *owner) int { return cmp.Compare(a.cost*units(b), b.cost*units(a)) })
			cost := 0.0
			for _, o := range scanned {
				if need <= 0 {
					break
				}
				taken := min(need, add(o))
				need -= taken
				cost += float64(o.cost*taken) / float64(units(o))
			}
			return need <= 0 && int(cost) <= spare
		}
		one := func(*owner) int { return 1 }
		requests := func(o *owner) int { return o.reqs }
		paths := func(o *owner) int { return max(len(o.paths), 1) }
		seen := make(map[string]struct{})
		newPaths := func(o *owner) int {
			before := len(seen)
			maps.Copy(seen, o.paths)
			return len(seen) - before
		}
		if !affordable(len(byName)/2, one, one) || !affordable(minReq, requests, requests) || !affordable(minPaths, paths, newPaths) {
			continue
		}
		w := s.scannerWindow(n)
		// Judged above. The total of all logs that count can be below the limit.
		w.scannerThresholds(cfg)
		w.scannerPct = 0
		for _, owner := range scanned {
			for i, o := range owner.stats {
				counted[owner.logs[i]] = counted[owner.logs[i]] || o.scannerErr[ip] > 0
				w.addTraffic(o, ip, true)
				w.scannerErr[ip] += o.scannerErr[ip]
				w.scannerReqs[ip] += o.scannerReqs[ip]
				copySet(w.scannerPaths, o.scannerPaths, ip)
				if _, ok := w.scannerSamples[ip]; !ok && o.scannerErr[ip] > 0 {
					w.scannerSamples[ip] = o.scannerSamples[ip]
				}
				w.trackScannerTime(ip, o.scannerTimes[ip].first)
				w.trackScannerTime(ip, o.scannerTimes[ip].last)
			}
		}
	}
	var used []spreadPart
	for i, l := range from {
		if counted[i] {
			used = append(used, l)
		}
	}
	return used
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
