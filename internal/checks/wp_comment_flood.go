package checks

import (
	"hash/maphash"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

func withinCommentFloodWindow(ts, now time.Time) bool {
	return !ts.IsZero() && !ts.Before(now.Add(-wpCommentFloodWindow)) && !ts.After(now)
}

func isCommentPost(target string) bool {
	const handler = "wp-comments-post.php"
	raw := target
	// Nginx ends the path at a "#" that a client did not remove.
	if end := strings.IndexAny(raw, "?#"); end >= 0 {
		raw = raw[:end]
	}
	if !strings.Contains(raw, handler) && !strings.Contains(raw, "%") {
		return false
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") || strings.ContainsRune(u.Path, 0) {
		return false
	}
	if u.IsAbs() && (u.Host == "" || u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	// Clean relative to the URL root so a traversal above it stays visible.
	p := path.Clean("." + u.Path)
	if p == ".." || strings.HasPrefix(p, "../") {
		return false
	}
	for part := range strings.SplitSeq(p, "/") {
		if part == handler {
			return true
		}
	}
	return false
}

type commentLogKind uint8

const (
	commentSite commentLogKind = iota
	commentCentral
	commentSiteTLS
	commentProxyTLS
)

// Plesk can log an HTTPS request at both its proxy and its origin.
func commentSiteLog(p, domain string) commentLogKind {
	base := filepath.Base(p)
	if domain != "" {
		switch base {
		case "access_ssl_log":
			return commentSiteTLS
		case "proxy_access_ssl_log":
			return commentProxyTLS
		}
	}
	return commentSite
}

type commentRequest struct {
	ip     string
	second int64
	target uint64
	status int
}

// commentPost is one request as one log recorded it.
type commentPost struct {
	commentRequest
	log    commentLogKind
	domain string
}

type commentSiteRequest struct {
	ip     string
	target uint64
	domain string
}

// siteRequest is one request shape at a site, counted for one purpose.
type siteRequest struct {
	ip     string
	target uint64
	use    copyUse
}

// copyUse names a counter of request volume. Counters with their own window
// or their own subset of the requests match copies on their own.
type copyUse uint8

const (
	copyRequests copyUse = iota
	copyErrors
	copyCrawl
)

type commentTLSLog struct {
	// Proxy minus origin count for this client, target and domain. Central
	// records can consume the excess only after all site logs have been read.
	surplus int
	// Exact central matches that could also belong to another domain.
	shared map[commentRequest]int
}

// commentLogCopies matches the records several logs hold for one login,
// XML-RPC, user enumeration or comment request.
type commentLogCopies struct {
	// Site logs are scanned first. The central Apache log shares the origin's
	// timestamp, even when the proxy was the first copy counted.
	site map[commentRequest]int
	tls  map[commentSiteRequest]*commentTLSLog
	// Proxy minus origin multiplicity of each exact signature at a site.
	proxy map[commentRequest]map[*commentTLSLog]int
}

var commentTargetSeed = maphash.MakeSeed()

// A short origin tail leaves surplus proxy posts available for exact central
// matches. A central row has no site name. If an earlier match used the only
// site that can supply this row, try moving that match to another eligible site.
func (c *commentLogCopies) matchProxy(key commentRequest, visited map[*commentTLSLog]bool) bool {
	candidates := c.proxy[key]
	for site, copies := range candidates {
		if copies <= 0 || visited[site] {
			continue
		}
		visited[site] = true
		if site.surplus > 0 {
			site.surplus--
		} else if !c.moveSharedMatch(site, visited) {
			continue
		}
		candidates[site]--
		if len(candidates) > 1 {
			if site.shared == nil {
				site.shared = make(map[commentRequest]int)
			}
			site.shared[key]++
		}
		return true
	}
	return false
}

func (c *commentLogCopies) moveSharedMatch(site *commentTLSLog, visited map[*commentTLSLog]bool) bool {
	for earlier := range site.shared {
		if c.matchProxy(earlier, visited) {
			site.shared[earlier]--
			if site.shared[earlier] == 0 {
				delete(site.shared, earlier)
			}
			c.proxy[earlier][site]++
			return true
		}
	}
	return false
}

func (c *commentLogCopies) duplicate(post commentPost) bool {
	key := post.commentRequest
	if post.log == commentCentral {
		if c.site[key] > 0 {
			c.site[key]--
			return true
		}
		return c.matchProxy(key, make(map[*commentTLSLog]bool))
	}
	if c.site != nil && post.log != commentProxyTLS {
		c.site[key]++
	}
	if post.log == commentSite {
		return false
	}

	if c.tls == nil {
		c.tls = make(map[commentSiteRequest]*commentTLSLog)
	}
	group := commentSiteRequest{key.ip, key.target, post.domain}
	site := c.tls[group]
	if site == nil {
		site = &commentTLSLog{}
		c.tls[group] = site
	}
	delta := -1
	if post.log == commentProxyTLS {
		delta = 1
	}
	if c.site != nil {
		if c.proxy == nil {
			c.proxy = make(map[commentRequest]map[*commentTLSLog]int)
		}
		if c.proxy[key] == nil {
			c.proxy[key] = make(map[*commentTLSLog]int)
		}
		c.proxy[key][site] += delta
	}
	site.surplus += delta
	return tlsCopy(post.log, site.surplus)
}

// tlsCopy reports whether a record just added to surplus, the proxy minus
// origin count, is one the other log already supplied.
func tlsCopy(kind commentLogKind, surplus int) bool {
	if kind == commentProxyTLS {
		return surplus <= 0
	}
	return surplus >= 0
}

// loggedTwice reports whether rec, which counts toward check, is a second
// record of a request another log already supplied.
func (s *domlogStats) loggedTwice(check string, rec accessLogRecord, ip string) bool {
	return s.commentCopies.duplicate(loggedPost(check, rec, ip))
}

// loggedPost is what the copies of a request that counts toward check share.
func loggedPost(check string, rec accessLogRecord, ip string) commentPost {
	// Keep a digest rather than retaining request strings and their backing log lines.
	target := maphash.String(commentTargetSeed, check+"\x00"+rec.target())
	return commentPost{
		commentRequest: commentRequest{ip: ip, second: rec.Time.Unix(), target: target, status: rec.Status},
		log:            rec.commentLog, domain: rec.Domain,
	}
}

// siteCopy is loggedTwice for the volume counters. They hold every request
// of a window, so only the two TLS logs of one site are matched.
func (s *domlogStats) siteCopy(use copyUse, rec accessLogRecord, ip string) bool {
	delta := 1
	switch rec.commentLog {
	case commentProxyTLS:
	case commentSiteTLS:
		delta = -1
	default:
		return false
	}
	site := s.siteCopies[rec.Domain]
	if site == nil {
		site = make(map[siteRequest]int)
		if s.siteCopies == nil {
			s.siteCopies = make(map[string]map[siteRequest]int)
		}
		s.siteCopies[rec.Domain] = site
	}
	key := siteRequest{ip, maphash.String(commentTargetSeed, rec.target()), use}
	site[key] += delta
	return tlsCopy(rec.commentLog, site[key])
}

// dropSiteCopies frees what siteCopy keeps for a site whose logs were read.
func (s *domlogStats) dropSiteCopies(domain string) {
	delete(s.siteCopies, domain)
	for _, w := range s.scannerWindows {
		w.dropSiteCopies(domain)
	}
	if s.unverified != nil {
		s.unverified.dropSiteCopies(domain)
	}
}

func (s *domlogStats) countCommentPost(rec accessLogRecord, ip string, r scanRecord, direct bool, cfg *config.Config) {
	if !isCommentPost(rec.target()) {
		return
	}
	// Either view can establish forwarded attribution or a recent site visit.
	s.observe("wp_comment_flood", ip, r, direct)
	if rec.Domain != "" && withinHTTPFloodWindow(rec.Time, cfg, s.scanTime) {
		s.recordAbuseDomain("wp_comment_flood", ip, rec.Domain)
	}
	post := loggedPost("wp_comment_flood", rec, ip)
	if s.comments == nil {
		s.comments = make(map[string][]commentPost)
	}
	s.comments[ip] = append(s.comments[ip], post)
	s.countComment(post)
}

func (s *domlogStats) countComment(post commentPost) {
	if s.commentCopies.duplicate(post) {
		return
	}
	s.commentPosts[post.ip]++
	if s.commentSites == nil {
		s.commentSites = make(map[string]map[string]struct{})
	}
	if s.commentSites[post.ip] == nil {
		s.commentSites[post.ip] = make(map[string]struct{})
	}
	s.commentSites[post.ip][post.domain] = struct{}{}
}
