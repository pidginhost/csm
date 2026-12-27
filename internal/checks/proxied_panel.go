package checks

import (
	"net/url"
	"path"
	"strings"
)

// proxySubdomainPath prefixes the requests LiteSpeed passes to the panel.
const proxySubdomainPath = "/___proxy_subdomain_"

// IsProxiedPanelRequest reports a web-server log record of a request that a
// cPanel proxy subdomain passed to the panel: the proxy path LiteSpeed logs
// in its central log. A client chooses the logged path, so the path counts
// only in a recognized central log (central), where proxied requests land,
// and only when it still starts with the prefix after the server's own
// decoding and dot-segment removal: a request a site actually served is never
// skipped. No log field names the proxy vhost reliably: a trailing quoted
// field can be a client header, and Apache keeps proxied requests out of its
// traffic log. The panel's own log carries these requests, so one request
// never counts as two families of evidence.
func IsProxiedPanelRequest(uri string, central bool) bool {
	if !central || !strings.HasPrefix(uri, proxySubdomainPath) {
		return false
	}
	raw, _, _ := strings.Cut(uri, "?")
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return false
	}
	return strings.HasPrefix(path.Clean(decoded), proxySubdomainPath)
}

// RequestNamesScript reports whether a logged request target names script. The
// server decodes the path before it runs a script, but logs it as sent.
func RequestNamesScript(uri, script string) bool {
	if strings.Contains(uri, script) {
		return true
	}
	path, _, _ := strings.Cut(uri, "?")
	if !strings.Contains(path, "%") {
		return false
	}
	// Decode each name on its own: a bad escape behind the script hides nothing.
	for name := range strings.SplitSeq(path, "/") {
		if decoded, err := url.PathUnescape(name); err == nil && strings.Contains(decoded, script) {
			return true
		}
	}
	return false
}
