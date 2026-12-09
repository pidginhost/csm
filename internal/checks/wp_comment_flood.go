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
	raw, _, _ := strings.Cut(target, "?")
	if strings.Contains(raw, "#") || (!strings.Contains(raw, handler) && !strings.Contains(raw, "%")) {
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

type commentSiteRequest struct {
	commentRequest
	domain string
}

type commentLogCopies struct {
	// Site logs are scanned first. Each matching central record consumes one copy.
	site map[commentRequest]int
	// Origin copies minus proxy copies, scoped to a single site's HTTPS logs.
	// The proxy stamps a request when it ends and the origin when it arrives,
	// so these pair on client and target only: within the window each post
	// counts once, as many times as the longer of the two logs holds it.
	tls map[commentSiteRequest]int
}

var commentTargetSeed = maphash.MakeSeed()

func (c *commentLogCopies) duplicate(rec accessLogRecord, ip, target string) bool {
	if c.site == nil && rec.commentLog == commentSite {
		return false
	}
	// Keep a digest rather than retaining request strings and their backing log lines.
	key := commentRequest{ip: ip, second: rec.Time.Unix(), target: maphash.String(commentTargetSeed, target), status: rec.Status}
	switch rec.commentLog {
	case commentCentral:
		if c.site[key] == 0 {
			return false
		}
		c.site[key]--
		return true
	case commentSiteTLS, commentProxyTLS:
		if c.tls == nil {
			c.tls = make(map[commentSiteRequest]int)
		}
		sk := commentSiteRequest{commentRequest{ip: key.ip, target: key.target}, rec.Domain}
		balance := c.tls[sk]
		if rec.commentLog == commentSiteTLS {
			c.tls[sk]++
			if balance < 0 {
				return true
			}
		} else {
			c.tls[sk]--
			if balance > 0 {
				return true
			}
		}
	}
	if c.site != nil {
		c.site[key]++
	}
	return false
}

func (s *domlogStats) countCommentPost(rec accessLogRecord, ip string, r scanRecord, direct bool, cfg *config.Config) {
	target := rec.URI
	if rec.fullURI != "" {
		target = rec.fullURI
	}
	if !isCommentPost(target) {
		return
	}
	// Even a second view of a request can establish forwarded attribution.
	s.observe("wp_comment_flood", ip, r, direct)
	if s.commentCopies.duplicate(rec, ip, target) {
		return
	}
	s.commentPosts[ip]++
	if s.commentSites == nil {
		s.commentSites = make(map[string]map[string]struct{})
	}
	if s.commentSites[ip] == nil {
		s.commentSites[ip] = make(map[string]struct{})
	}
	s.commentSites[ip][rec.Domain] = struct{}{}
	if rec.Domain != "" && withinHTTPFloodWindow(rec.Time, cfg, s.scanTime) {
		s.recordAbuseDomain("wp_comment_flood", ip, rec.Domain)
	}
}
