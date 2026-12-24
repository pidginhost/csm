package checks

import (
	"net/netip"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// A report and a central confirmation use an address only when admission
// would too, or when the operator's own proxy vouched for the client.
func TestUnverifiedWebAddress(t *testing.T) {
	const (
		client  = "203.0.113.90"
		proxy   = "192.0.2.10"
		tenant  = "192.0.2.77"
		cdnEdge = "198.51.100.200"
	)
	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	rewriting := HTTPRewrite{State: RewriteActive, Server: platform.WSApache, Directive: "RemoteIPHeader X-Forwarded-For"}
	type visit struct {
		peer string
		ago  time.Duration
	}
	for _, tc := range []struct {
		name    string
		rewrite HTTPRewrite
		check   string
		kind    admission.Attribution
		from    admission.ProducerID
		peers   []visit
		want    admission.Cause
	}{
		{"direct", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, []visit{{client, 0}}, 0},
		{"proxied", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, []visit{{proxy, 0}}, 0},
		{"proxied long before", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, []visit{{proxy, 30 * time.Minute}}, admission.CauseUnreachable},
		{"known edge", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, []visit{{cdnEdge, 0}}, admission.CauseUnreachable},
		{"proxied and known edge", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, []visit{{proxy, 0}, {cdnEdge, 5 * time.Minute}}, admission.CauseUnreachable},
		{"forged", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, []visit{{tenant, 0}}, admission.CauseForgedClient},
		{"forged and direct", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, []visit{{client, 0}, {tenant, 0}}, admission.CauseForgedClient},
		{"forged and proxied", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, []visit{{proxy, 0}, {tenant, 0}}, admission.CauseForgedClient},
		{"unknown", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, nil, admission.CauseRewrittenLog},
		{"unread server", HTTPRewrite{}, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, nil, admission.CauseRewrittenLog},
		{"forwarded in the log", rewriting, "wp_login_bruteforce", admission.AttributionTrustedHTTPChain, ProducerDomlogScan, []visit{{client, 0}}, admission.CauseRewrittenLog},
		{"no source kept", rewriting, "xmlrpc_abuse", admission.AttributionUnknown, "", []visit{{client, 0}}, admission.CauseRewrittenLog},
		{"HAProxy read the peer", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerHAProxyJournal, nil, 0},
		{"not a web finding", rewriting, "pam_bruteforce", admission.AttributionPeer, ProducerPAMSocket, nil, 0},
		{"nothing rewrites", HTTPRewrite{State: RewriteNone}, "wp_login_bruteforce", admission.AttributionHTTPPeer, ProducerAccessLog, nil, 0},
		{"nothing rewrites, forwarded", HTTPRewrite{State: RewriteNone}, "wp_login_bruteforce", admission.AttributionTrustedHTTPChain, ProducerDomlogScan, nil, 0},
		{"nothing rewrites, no source", HTTPRewrite{State: RewriteNone}, "xmlrpc_abuse", admission.AttributionUnknown, "", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withWebPeers(t, 100)
			prevRewrite, prevCfg := CurrentHTTPRewrite(), config.Active()
			t.Cleanup(func() { SetHTTPRewrite(prevRewrite); config.SetActive(prevCfg) })
			prevEdges := knownProxyPrefixes
			knownProxyPrefixes = []netip.Prefix{netip.MustParsePrefix(cdnEdge + "/32")}
			t.Cleanup(func() { knownProxyPrefixes = prevEdges })
			cfg := &config.Config{}
			cfg.WebServer.TrustedProxies = []string{proxy}
			config.SetActive(cfg)
			SetHTTPRewrite(tc.rewrite)
			for _, v := range tc.peers {
				ObserveWebPeer(at.Add(-v.ago), netip.MustParseAddr(v.peer), netip.MustParseAddr(client), cfg)
			}
			f := alert.Finding{Check: tc.check, Severity: alert.Critical, SourceIP: client, Timestamp: at.Add(time.Second), Attribution: tc.kind}
			if tc.from != "" {
				f.Observation = alert.Observation{Producer: string(tc.from), Stream: "access", Cursor: "offset=9", ObservedAt: at}
			}
			err := UnverifiedWebAddress(f)
			if (err == nil) != (tc.want == 0) || admission.CauseOf(err) != tc.want {
				t.Fatalf("err = %v (cause %v), want cause %v", err, admission.CauseOf(err), tc.want)
			}
		})
	}
}
