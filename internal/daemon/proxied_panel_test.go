package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

func TestAccessLogWatcherCountsCustomWebsiteProxyPaths(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprint("late=", late), func(t *testing.T) {
			resetAccessLogTrackerState()
			t.Cleanup(resetAccessLogTrackerState)
			oldInterval := logWatcherRetryInterval
			logWatcherRetryInterval = 10 * time.Millisecond
			t.Cleanup(func() { logWatcherRetryInterval = oldInterval })
			root := t.TempDir()
			website := filepath.Join(root, "site.example-ssl_log")
			panel, server := platform.PanelCPanel, platform.WSApache
			platform.ResetForTest()
			platform.SetOverrides(platform.Overrides{
				Panel: &panel, WebServer: &server,
				AccessLogPaths: []string{website},
				DomlogGlobs:    []string{filepath.Join(root, "*-ssl_log")},
				ErrorLogPaths:  []string{filepath.Join(root, "error_log")},
			})
			t.Cleanup(platform.ResetForTest)
			cfg := &config.Config{}
			cfg.MailLogs.Source = "file"
			cfg.MailLogs.File = filepath.Join(root, "mail_log")
			if !late {
				if err := os.WriteFile(website, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			d := New(cfg, nil, nil, "")
			d.startLogWatchers()
			t.Cleanup(func() { close(d.stopCh); d.wg.Wait() })
			if late {
				if err := os.WriteFile(website, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			deadline := time.After(2 * time.Second)
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			var watcher *LogWatcher
			for watcher == nil {
				d.logWatchersMu.Lock()
				for _, w := range d.logWatchers {
					if w.path == website {
						watcher = w
					}
				}
				d.logWatchersMu.Unlock()
				if watcher != nil {
					break
				}
				select {
				case <-deadline:
					t.Fatal("website watcher did not attach")
				case <-ticker.C:
				}
			}
			var findings []alert.Finding
			for i := 0; i < accessLogWPLoginThreshold; i++ {
				findings = append(findings, watcher.handler(makeAccessLogLine("192.0.2.30", "POST", "/___proxy_subdomain_cpanel/wp-login.php"), cfg)...)
			}
			if len(findings) != 1 || findings[0].Check != "wp_login_bruteforce" || findings[0].SourceIP != "192.0.2.30" {
				t.Fatalf("custom website findings %+v, want one login finding", findings)
			}
		})
	}
}

// cPanel proxy subdomains reach the panel through the web server; LiteSpeed
// logs them under /___proxy_subdomain_<service>/ in its central log. The
// panel producers own those requests; the web-attack handler skips them. A
// trailing quoted field naming the proxy vhost can be a client header, so it
// never marks a request as panel traffic.
func TestAccessLogSkipsProxiedPanelRequests(t *testing.T) {
	resetAccessLogTrackerState()
	t.Cleanup(resetAccessLogTrackerState)
	cfg := &config.Config{}
	for name, line := range map[string]string{
		"proxy path": makeAccessLogLine("203.0.113.81", "POST", "/___proxy_subdomain_cpanel/3rdparty/phpMyAdmin/index.php"),
	} {
		for i := 0; i < accessLogAdminPanelThreshold; i++ {
			if got := parseAccessLogBruteForce(line, cfg); len(got) != 0 {
				t.Fatalf("%s: proxied request gave %+v", name, got)
			}
		}
	}
	for name, line := range map[string]string{
		"direct":          makeAccessLogLine("203.0.113.83", "POST", "/phpmyadmin/index.php"),
		"nested marker":   makeAccessLogLine("203.0.113.83", "POST", "/archive/___proxy_subdomain_text/phpmyadmin/index.php"),
		"query marker":    makeAccessLogLine("203.0.113.83", "POST", "/phpmyadmin/index.php?next=/___proxy_subdomain_text/"),
		"UA marker":       strings.Replace(makeAccessLogLine("203.0.113.83", "POST", "/phpmyadmin/index.php"), `"Mozilla"`, `"proxy-subdomains-vhost.localhost"`, 1),
		"quoted UA":       strings.Replace(makeAccessLogLine("203.0.113.83", "POST", "/phpmyadmin/index.php"), `"Mozilla"`, `"agent \"proxy-subdomains-vhost.localhost\""`, 1),
		"later extension": makeAccessLogLine("203.0.113.83", "POST", "/phpmyadmin/index.php") + ` "site.example" "proxy-subdomains-vhost.localhost"`,
		"proxy vhost":     makeAccessLogLine("203.0.113.83", "POST", "/phpmyadmin/index.php") + ` "proxy-subdomains-vhost.localhost"`,
		"vhost then XFF":  makeAccessLogLine("203.0.113.83", "POST", "/phpmyadmin/index.php") + ` "proxy-subdomains-vhost.localhost" "192.0.2.1"`,
	} {
		resetAccessLogTrackerState()
		var findings []alert.Finding
		for i := 0; i < accessLogAdminPanelThreshold; i++ {
			findings = append(findings, parseAccessLogBruteForce(line, cfg)...)
		}
		if len(findings) != 1 || findings[0].Check != "admin_panel_bruteforce" {
			t.Fatalf("%s: findings %+v, want one direct admin-panel finding", name, findings)
		}
	}
}

// A client can put the proxy prefix in front of a path the site serves; the
// handler still counts it, because only the normalized path decides.
func TestAccessLogCountsEscapedProxyPaths(t *testing.T) {
	resetAccessLogTrackerState()
	t.Cleanup(resetAccessLogTrackerState)
	cfg := &config.Config{}
	var fired bool
	for i := 0; i < accessLogAdminPanelThreshold; i++ {
		line := makeAccessLogLine("203.0.113.87", "POST", "/___proxy_subdomain_cpanel/../phpmyadmin/index.php")
		fired = fired || len(parseAccessLogBruteForce(line, cfg)) > 0
	}
	if !fired {
		t.Fatal("a phpMyAdmin brute force behind an escaped proxy prefix was skipped")
	}
}

// One proxied panel session seen by the web server log and by the panel log
// stays one family of evidence, so it never corroborates itself into C3.
func TestProxiedPanelSessionStaysOneFamily(t *testing.T) {
	resetAccessLogTrackerState()
	t.Cleanup(resetAccessLogTrackerState)
	cfg := &config.Config{}
	ip := "203.0.113.84"
	var findings []alert.Finding
	for i := 0; i < accessLogAdminPanelThreshold; i++ {
		findings = append(findings, parseAccessLogBruteForce(makeAccessLogLine(ip, "POST", "/___proxy_subdomain_cpanel/3rdparty/phpMyAdmin/index.php"), cfg)...)
		if i >= accessLogWPLoginThreshold {
			continue // one assessment holds few roots
		}
		findings = append(findings, parseAccessLogLineEnhanced(fmt.Sprintf(`%s - proxy [10/02/2026:12:00:%02d -0000] "POST /cpsess%d/json-api/cpanel HTTP/1.1" 401 0 "-" "Mozilla" "-" 2083`, ip, i, i), cfg)...)
	}
	reg, err := admission.NewRegistry(checkpolicy.AdmissionPolicy)
	if err != nil {
		t.Fatal(err)
	}
	producers := map[string]*admission.Producer{}
	for _, entry := range checkpolicy.ProducerTable() {
		if entry.Spec.ID != checkpolicy.ProducerAccessLog && entry.Spec.ID != checkpolicy.ProducerCpanelAccessLog {
			continue
		}
		prod, regErr := reg.Register(entry.Spec)
		if regErr != nil {
			t.Fatal(regErr)
		}
		for _, check := range entry.Spec.Checks {
			producers[check] = prod
		}
	}
	target, err := admission.CanonicalAddress(ip, admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	var roots []admission.Evidence
	for i, f := range findings {
		prod, ok := producers[f.Check]
		if !ok {
			continue
		}
		sev := admission.SeverityHigh
		if f.Severity == alert.Critical {
			sev = admission.SeverityCritical
		}
		e, mintErr := prod.Mint(admission.EvidenceInput{
			Check: f.Check, FindingID: "0123456789abcdef", Severity: sev, Attribution: f.Attribution,
			Observation: admission.ObservationRef{Stream: "fixture-" + f.Check, Cursor: fmt.Sprint(i), Version: 1},
			ObservedAt:  observed, Parser: admission.ParserRef{Name: "fixture", Version: 1}, Target: target,
		})
		if mintErr != nil {
			t.Fatalf("mint %s: %v", f.Check, mintErr)
		}
		roots = append(roots, e)
	}
	if len(roots) == 0 {
		t.Fatal("no evidence minted; the panel log should give at least one root")
	}
	a, err := admission.Assess(target, roots, observed.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if a.Corroborated || a.Tier.Class != admission.ClassC2 {
		t.Fatalf("assessment %+v, want one family at C2", a)
	}
}
