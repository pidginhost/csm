package checks

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/netutil"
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
		{"direct", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{client, 0}}, 0},
		{"proxied", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{proxy, 0}}, 0},
		{"gap between proxy visits", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{proxy, -10 * time.Minute}, {proxy, 10 * time.Minute}}, admission.CauseUnreachable},
		{"earlier proxy visit", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{proxy, -10 * time.Minute}, {proxy, 0}}, 0},
		{"restored peer kind", rewriting, "xmlrpc_abuse", admission.AttributionPeer, checkpolicy.ProducerDomlogScan, nil, admission.CauseRewrittenLog},
		{"proxied long before", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{proxy, 30 * time.Minute}}, admission.CauseUnreachable},
		{"known edge", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{cdnEdge, 0}}, admission.CauseUnreachable},
		{"proxied and known edge", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{proxy, 0}, {cdnEdge, 5 * time.Minute}}, admission.CauseUnreachable},
		{"forged", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{tenant, 0}}, admission.CauseForgedClient},
		{"forged and direct", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{client, 0}, {tenant, 0}}, admission.CauseForgedClient},
		{"forged and proxied", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, []visit{{proxy, 0}, {tenant, 0}}, admission.CauseForgedClient},
		{"unknown", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, nil, admission.CauseRewrittenLog},
		{"unread server", HTTPRewrite{}, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, nil, admission.CauseRewrittenLog},
		{"forwarded in the log", rewriting, "wp_login_bruteforce", admission.AttributionTrustedHTTPChain, checkpolicy.ProducerDomlogScan, []visit{{client, 0}}, admission.CauseRewrittenLog},
		{"no source kept", rewriting, "xmlrpc_abuse", admission.AttributionUnknown, "", []visit{{client, 0}}, admission.CauseRewrittenLog},
		{"HAProxy read the peer", rewriting, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerHAProxyJournal, nil, 0},
		{"not a web finding", rewriting, "pam_bruteforce", admission.AttributionPeer, checkpolicy.ProducerPAMSocket, nil, 0},
		{"nothing rewrites", HTTPRewrite{State: RewriteNone}, "wp_login_bruteforce", admission.AttributionHTTPPeer, checkpolicy.ProducerAccessLog, nil, 0},
		{"nothing rewrites, forwarded", HTTPRewrite{State: RewriteNone}, "wp_login_bruteforce", admission.AttributionTrustedHTTPChain, checkpolicy.ProducerDomlogScan, nil, 0},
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

// nginx has no peer log. Its settings alone can prove that only an edge which
// sets the header itself named the client, and then blocking, reports and
// central confirmation all accept the address.
func TestWebAddressNginxFollowsAdmission(t *testing.T) {
	const edge = "198.51.100.200"
	for name, tc := range map[string]struct {
		from []string
		want admission.Cause
	}{
		"only the edge":    {[]string{edge}, 0},
		"any other source": {[]string{edge, "192.0.2.0/24"}, admission.CauseRewrittenLog},
	} {
		t.Run(name, func(t *testing.T) {
			withWebPeers(t, 10)
			withHostAddresses(t, "192.0.2.15")
			t.Cleanup(SetCloudflarePrefixesForTest([]netip.Prefix{netip.MustParsePrefix(edge + "/32")}))
			withHTTPRewrite(t, HTTPRewrite{State: RewriteActive, Server: platform.WSNginx,
				RealIP: &NginxRealIP{Headers: []string{"CF-Connecting-IP"}, From: tc.from}})
			at := time.Now().Add(-time.Minute)
			f := alert.Finding{Check: "wp_login_bruteforce", SourceIP: "203.0.113.90", Timestamp: at,
				Attribution: admission.AttributionHTTPPeer,
				Observation: alert.Observation{Producer: string(checkpolicy.ProducerAccessLog), Stream: "access", Cursor: "offset=9", ObservedAt: at}}
			if _, _, err := AdmissionEvidence(f); (err == nil) != (tc.want == 0) || admission.CauseOf(err) != tc.want {
				t.Errorf("admission: %v, want cause %v", err, tc.want)
			}
			if err := UnverifiedWebAddress(f); (err == nil) != (tc.want == 0) || admission.CauseOf(err) != tc.want {
				t.Errorf("report: %v, want cause %v", err, tc.want)
			}
		})
	}
}

func TestWebAddressNginxQueuedTrust(t *testing.T) {
	withWebPeers(t, 10)
	const proxy = "192.0.2.10"
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive, Server: platform.WSNginx,
		RealIP: &NginxRealIP{Headers: []string{"proxy_protocol"}, From: []string{proxy}}})
	previous := config.Active()
	t.Cleanup(func() { config.SetActive(previous) })
	trusted := &config.Config{}
	trusted.WebServer.TrustedProxies = []string{proxy}
	lookups := 0
	t.Cleanup(netutil.SetHostAddressLookup(func() ([]net.IP, error) {
		lookups++
		return nil, nil
	}))
	f := httpPeerFinding("203.0.113.90")
	config.SetActive(nil)
	before := WebAddressFor(f)
	config.SetActive(trusted)
	during := WebAddressFor(f)
	if lookups != 0 {
		t.Errorf("queueing read host interfaces %d times", lookups)
	}
	var reads WebPeerReads
	if _, err := before.Verify(&reads); admission.CauseOf(err) != admission.CauseRewrittenLog {
		t.Errorf("trust added after queueing: %v, want refusal", err)
	}
	if _, err := during.Verify(&reads); err != nil || lookups == 0 {
		t.Errorf("trusted proxy: %v, interface reads = %d", err, lookups)
	}
	config.SetActive(nil)
	if _, err := during.Verify(&reads); admission.CauseOf(err) != admission.CauseRewrittenLog {
		t.Errorf("trust removed after queueing: %v, want refusal", err)
	}
}

func TestWebAddressProxyTrust(t *testing.T) {
	withWebPeers(t, 10)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive})
	client := netip.MustParseAddr("203.0.113.90")
	proxy := netip.MustParseAddr("192.0.2.10")
	cfg := &config.Config{}
	cfg.Challenge.TrustedProxies = []string{proxy.String()}
	t.Cleanup(netutil.SetHostAddressLookup(func() ([]net.IP, error) { return []net.IP{proxy.AsSlice()}, nil }))
	at := time.Now().Add(-time.Minute)
	if got := ObserveWebPeer(at, proxy, client, cfg); got != PeerProxied || WebPeerVerdict(client, at) != PeerProxied {
		t.Fatalf("admission peer = %v, want proxied", got)
	}
	f := alert.Finding{Check: "xmlrpc_abuse", SourceIP: client.String(), Timestamp: at,
		Attribution: admission.AttributionHTTPPeer,
		Observation: alert.Observation{Producer: string(checkpolicy.ProducerDomlogScan), ObservedAt: at}}
	if err := UnverifiedWebAddress(f); admission.CauseOf(err) != admission.CauseUnreachable {
		t.Fatalf("local proxy: %v, want unreachable", err)
	}
}

func TestWebAddressMixedVisitsKeepAdmissionVerdict(t *testing.T) {
	withWebPeers(t, 10)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive})
	client := netip.MustParseAddr("203.0.113.90")
	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	webPeers.observe(at.Add(-time.Minute), client, PeerDirect)
	webPeers.observe(at, client, PeerProxied)
	f := alert.Finding{Check: "wp_login_bruteforce", SourceIP: client.String(), Timestamp: at,
		Attribution: admission.AttributionHTTPPeer,
		Observation: alert.Observation{Producer: string(checkpolicy.ProducerAccessLog), Stream: "access", Cursor: "offset=9", ObservedAt: at}}
	batch, err := WebAddressFor(f).Verify(new(WebPeerReads))
	if err != nil {
		t.Fatalf("trusted proxy: %v", err)
	}
	for _, b := range []*WebPeerBatch{nil, batch} {
		if _, _, err := AdmissionEvidence(f, b); admission.CauseOf(err) != admission.CauseUnreachable {
			t.Fatalf("admission: %v, want unreachable", err)
		}
	}
}

func TestWebAddressEdgeHistory(t *testing.T) {
	client := netip.MustParseAddr("203.0.113.90")
	at := time.Now().Add(-4 * time.Hour).Truncate(time.Second)
	for _, loss := range []string{"eviction", "pruning", "run replacement", "late edge", "reader replacement"} {
		t.Run(loss, func(t *testing.T) {
			withWebPeers(t, 1)
			withHTTPRewrite(t, HTTPRewrite{State: RewriteActive})
			f := alert.Finding{Check: "xmlrpc_abuse", SourceIP: client.String(), Timestamp: at,
				Attribution: admission.AttributionHTTPPeer,
				Observation: alert.Observation{Producer: string(checkpolicy.ProducerDomlogScan), ObservedAt: at}}
			webPeers.observe(at, client, PeerProxied)
			if err := UnverifiedWebAddress(f); err != nil {
				t.Fatalf("initial confirmation: %v", err)
			}
			edge := at.Add(-webPeerWindow)
			next := at.Add(2 * webPeerSkew)
			if loss != "late edge" && loss != "reader replacement" {
				webPeers.observe(edge, client, peerEdge)
			}
			switch loss {
			case "eviction":
				webPeers.observe(at, netip.MustParseAddr("203.0.113.91"), PeerProxied)
			case "pruning":
				webPeers.observe(at.Add(webPeerRetention+time.Minute), client, PeerDirect)
				webPeers.mu.Lock()
				webPeers.pruneLocked()
				webPeers.mu.Unlock()
			case "run replacement":
				webPeers.observe(next, client, peerEdge)
			case "late edge":
				webPeers.observe(next, client, peerEdge)
				webPeers.observe(edge, client, peerEdge)
			case "reader replacement":
				SetWebPeerDrain(func(time.Duration) bool {
					SetWebPeerDrain(nil)
					return true
				})
			}
			webPeers.observe(at, client, PeerProxied)
			if err := UnverifiedWebAddress(f); err == nil {
				t.Fatal("expected confirmation to be withheld")
			}
			if loss == "run replacement" || loss == "late edge" {
				if got := WebPeerVerdict(client, at); got != PeerProxied {
					t.Fatalf("admission peer = %v, want proxied", got)
				}
			}
		})
	}
}
