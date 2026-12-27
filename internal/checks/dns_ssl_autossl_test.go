package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

const autoSSLTestDir = "/var/cpanel/logs/autossl/"

func autoSSLInstalled(account, domain string) string {
	return fmt.Sprintf("5:12:20 AM SUCCESS The system has installed a new certificate onto “%s”’s website “%s”.\n", account, domain)
}

// autoSSLHost is a cPanel host that hosts domains, given as "domain: account".
func autoSSLHost(t *testing.T, domains ...string) *trackedHost {
	t.Helper()
	h := newTrackedHost(t)
	h.hosts(domains...)
	h.run("2026-01-01T00:00:00Z", "The system has completed the AutoSSL check.\n")
	return h
}

func (h *trackedHost) hosts(domains ...string) {
	h.t.Helper()
	h.write("/etc/userdomains", strings.Join(domains, "\n")+"\n*: nobody\n")
}

func (h *trackedHost) run(name, log string) {
	h.t.Helper()
	h.write(autoSSLTestDir+name+"/txt", log)
	h.write(autoSSLTestDir+name+"/json", "{}\n")
}

func (h *trackedHost) certificates() (domains []string, found []alert.Finding, incomplete bool) {
	h.t.Helper()
	ctx, collector := withIncompleteCheckCollector(context.Background())
	found = CheckSSLCertIssuance(ctx, h.cfg, h.st)
	for _, f := range found {
		domains = append(domains, f.Domain)
	}
	return domains, found, collector.contains("ssl_certs")
}

func (h *trackedHost) wantCertificates(what string, want ...string) {
	h.t.Helper()
	got, _, incomplete := h.certificates()
	if incomplete || !slices.Equal(got, want) {
		h.t.Fatalf("%s: domains %q, incomplete %v, want %q", what, got, incomplete, want)
	}
}

func TestAutoSSLReportsFirstCertificateOnly(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("old.example.com: alice", "new.example.com: bob")
	h.run("2026-01-02T00:00:00Z", autoSSLInstalled("alice", "old.example.com")+autoSSLInstalled("bob", "new.example.com"))
	domains, found, incomplete := h.certificates()
	if incomplete || !slices.Equal(domains, []string{"new.example.com"}) {
		t.Fatalf("new certificate: domains %q, incomplete %v", domains, incomplete)
	}
	if f := found[0]; f.Check != "ssl_cert_issued" || f.TenantID != "bob" || !strings.Contains(f.Message, "new.example.com") || !strings.Contains(f.Details, "installed a new certificate") {
		t.Errorf("finding %+v", f)
	}
	h.wantCertificates("same logs")
	h.run("2026-03-01T00:00:00Z", autoSSLInstalled("bob", "new.example.com"))
	h.wantCertificates("renewal")
}

// The formats earlier releases stored say nothing about domains.
func TestAutoSSLUpgradeRecordsExistingDomainsSilently(t *testing.T) {
	for _, stored := range []string{"", "0", "2", `{"2026-01-01T00:00:00Z":true}`, `{}`, `{"runs":`} {
		h := autoSSLHost(t, "old.example.com: alice", "bare.example.com: bob")
		h.run("2026-01-02T00:00:00Z", autoSSLInstalled("alice", "old.example.com")+autoSSLInstalled("alice", "gone.example.com"))
		if stored != "" {
			h.st.SetRaw("_ssl_autossl_count", stored)
		}
		h.wantCertificates("upgrade from " + stored)
		h.hosts("old.example.com: alice", "bare.example.com: bob", "new.example.com: bob")
		h.run("2026-01-03T00:00:00Z", autoSSLInstalled("alice", "old.example.com")+autoSSLInstalled("bob", "bare.example.com")+autoSSLInstalled("bob", "new.example.com"))
		h.wantCertificates("after the upgrade from "+stored, "new.example.com")
	}
}

func TestAutoSSLRunInProgressIsReadToItsEnd(t *testing.T) {
	h := autoSSLHost(t, "a.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("a.example.com: alice", "b.example.com: alice", "c.example.com: alice")
	log := autoSSLInstalled("alice", "b.example.com")
	second := autoSSLInstalled("alice", "c.example.com")
	cut := strings.Index(second, "ample.com")
	h.run("2026-01-02T00:00:00Z", log+second[:cut])
	h.wantCertificates("first part", "b.example.com")
	h.wantCertificates("no progress")
	h.run("2026-01-02T00:00:00Z", log+second)
	h.wantCertificates("second part", "c.example.com")
	h.wantCertificates("finished")
}

func TestAutoSSLServiceNamesBelongToTheirDomain(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("old.example.com: alice", "new.example.com: bob")
	var known, fresh strings.Builder
	for _, label := range []string{"www", "mail", "webmail", "cpanel", "webdisk", "whm", "cpcontacts", "cpcalendars", "autodiscover", "autoconfig", "*"} {
		known.WriteString(autoSSLInstalled("alice", label+".old.example.com"))
		fresh.WriteString(autoSSLInstalled("bob", label+".new.example.com"))
	}
	h.run("2026-01-02T00:00:00Z", known.String())
	h.wantCertificates("service names of a known domain")
	h.run("2026-01-03T00:00:00Z", fresh.String())
	h.wantCertificates("service names of a new domain", "new.example.com")
	h.hosts("old.example.com: alice", "new.example.com: bob", "webmail.old.example.com: alice")
	h.run("2026-01-04T00:00:00Z", autoSSLInstalled("alice", "webmail.old.example.com"))
	h.wantCertificates("a site of its own", "webmail.old.example.com")
}

// Only a line that says a certificate is there names a new domain, and other
// names in it are not domains of this host.
func TestAutoSSLIgnoresOrdinaryLogText(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("old.example.com: alice", "new.example.com: alice")
	h.run("2026-01-02T00:00:00Z", strings.Join([]string{
		"Log for the AutoSSL run for “alice”: Friday, January 2, 2026 5:12:01 AM GMT+0000 (Let’s Encrypt™)",
		"5:12:01 AM Analyzing “new.example.com” (website) …",
		"\t5:12:01 AM ERROR TLS Status: Defective",
		"\t5:12:01 AM ERROR Defect: NO_SSL: No SSL certificate is installed.",
		"\t5:12:02 AM WARN Local HTTP DCV error (new.example.com): “new.example.com” does not resolve to any IP addresses on the internet.",
		"\t5:12:03 AM The system will attempt to renew the SSL certificate for the website (old.example.com: old.example.com www.old.example.com).",
		"\t5:12:09 AM The SSL certificate is now installed onto the domain “old.example.com” using the IP address “203.0.113.9”; see https://docs.example.org/a.conf.",
		"5:12:20 AM The system has completed the AutoSSL check.",
	}, "\n")+"\n")
	h.wantCertificates("renewal beside a failed validation")
	h.run("2026-01-03T00:00:00Z", autoSSLInstalled("alice", "new.example.com"))
	h.wantCertificates("validation passed later", "new.example.com")
}

func autoSSLStored(t *testing.T, h *trackedHost) autoSSLState {
	t.Helper()
	raw, _ := h.st.GetRaw("_ssl_autossl_count")
	var stored autoSSLState
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	return stored
}

// A domain can leave the domain map while its account is restored or moved.
func TestAutoSSLRenewalStaysSilentAfterDomainReturns(t *testing.T) {
	h := autoSSLHost(t, "a.example.com: alice", "b.example.com: bob")
	h.wantCertificates("first scan")
	h.hosts("b.example.com: bob")
	h.wantCertificates("domain gone")
	h.run("2026-01-02T00:00:00Z", autoSSLInstalled("alice", "a.example.com"))
	h.wantCertificates("late line of the domain that is gone")
	h.hosts("a.example.com: carol", "b.example.com: bob")
	h.run("2026-01-03T00:00:00Z", autoSSLInstalled("carol", "a.example.com"))
	h.wantCertificates("renewal in another account")

	h.hosts("b.example.com: bob")
	h.wantCertificates("domain gone again")
	stored := autoSSLStored(t, h)
	stored.Domains["carol"]["a.example.com"] = time.Now().Add(-autoSSLCertLifetime - time.Hour).Unix()
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	h.st.SetRaw("_ssl_autossl_count", string(raw))
	h.wantCertificates("certificate expired")
	if got := autoSSLStored(t, h).Domains; len(got) != 1 || len(got["bob"]) != 1 {
		t.Errorf("remembered domains %v, want bob's alone", got)
	}
}

func TestAutoSSLReportsDomainRemovedBeforeTheScan(t *testing.T) {
	h := autoSSLHost(t, "example.com: alice")
	h.wantCertificates("first scan")
	h.run("2026-01-02T00:00:00Z", autoSSLInstalled("alice", "login.example.com")+autoSSLInstalled("alice", "www.login.example.com"))
	h.wantCertificates("subdomain added and removed", "login.example.com")
	h.run("2026-01-03T00:00:00Z", autoSSLInstalled("alice", "login.example.com"))
	h.wantCertificates("same subdomain again")
}

func TestAutoSSLFloodDoesNotHideOtherAccounts(t *testing.T) {
	h := autoSSLHost(t, "a.example.com: alice", "b.example.com: bob")
	h.wantCertificates("first scan")
	domains := []string{"a.example.com: alice", "b.example.com: bob", "new.example.net: bob"}
	var log strings.Builder
	for i := range 3000 {
		name := fmt.Sprintf("s%d.a.example.com", i)
		domains = append(domains, name+": alice")
		log.WriteString(autoSSLInstalled("alice", name))
	}
	h.hosts(domains...)
	h.run("2026-01-02T00:00:00Z", log.String()+autoSSLInstalled("bob", "new.example.net"))
	got, found, incomplete := h.certificates()
	if incomplete || len(found) != maxAutoSSLFindings+2 || !slices.Contains(got, "new.example.net") {
		t.Fatalf("%d findings, incomplete %v, other account reported %v", len(found), incomplete, slices.Contains(got, "new.example.net"))
	}
	if rest := fmt.Sprintf("%d more", 3000-maxAutoSSLFindings); !slices.ContainsFunc(found, func(f alert.Finding) bool {
		return f.TenantID == "alice" && strings.Contains(f.Message, rest)
	}) {
		t.Errorf("no finding counts the other new domains: %+v", found)
	}
	h.run("2026-03-01T00:00:00Z", log.String())
	h.wantCertificates("renewals")
}

// Text the budget leaves over is read by the next scans, with a visible gap.
func TestAutoSSLReadBudgetDelaysButKeepsCertificates(t *testing.T) {
	h := autoSSLHost(t, "a.example.com: alice", "b.example.com: bob")
	h.wantCertificates("first scan")
	previous := autoSSLReadBudget
	autoSSLReadBudget = 1000
	t.Cleanup(func() { autoSSLReadBudget = previous })
	h.hosts("a.example.com: alice", "b.example.com: bob", "new.example.net: bob")
	h.run("2026-01-02T00:00:00Z", strings.Repeat("filler of one account\n", 110))
	h.run("2026-01-03T00:00:00Z", autoSSLInstalled("bob", "new.example.net"))
	for scan := range 2 {
		if got, _, incomplete := h.certificates(); !incomplete || len(got) != 0 {
			t.Fatalf("scan %d: domains %q, incomplete %v", scan, got, incomplete)
		}
	}
	h.wantCertificates("last part", "new.example.net")
}

func TestAutoSSLAccountWithTooManyDomains(t *testing.T) {
	previous := maxAutoSSLDomains
	maxAutoSSLDomains = 5
	t.Cleanup(func() { maxAutoSSLDomains = previous })
	h := autoSSLHost(t, "a.example.com: alice", "b.example.com: bob")
	h.wantCertificates("first scan")
	domains := []string{"b.example.com: bob", "new.example.net: bob"}
	var log strings.Builder
	for i := range 8 {
		name := fmt.Sprintf("s%d.a.example.com", i)
		domains = append(domains, name+": alice")
		log.WriteString(autoSSLInstalled("alice", name))
	}
	h.hosts(domains...)
	h.run("2026-01-02T00:00:00Z", log.String()+autoSSLInstalled("bob", "new.example.net"))
	got, _, _ := h.certificates()
	if !slices.Contains(got, "new.example.net") || len(got) > 8 {
		t.Fatalf("domains %q, want the other account's as well", got)
	}
	full := func(what string, want bool) {
		t.Helper()
		got, found, _ := h.certificates()
		named := len(found) == 1 && got[0] == "" && found[0].TenantID == "alice" && strings.Contains(found[0].Message, "too many domains")
		if named != want || !want && len(found) != 0 {
			t.Fatalf("%s: %+v", what, found)
		}
	}
	h.run("2026-01-03T00:00:00Z", log.String())
	full("renewals of the full account", true)
	if stored := autoSSLStored(t, h).Domains; stored["alice"] != nil || len(stored["bob"]) != 2 {
		t.Errorf("remembered domains %v", stored)
	}
	h.hosts("b.example.com: bob", "new.example.net: bob")
	full("account away", false)
	h.hosts("s1.a.example.com: alice", "b.example.com: bob", "new.example.net: bob")
	h.run("2026-01-04T00:00:00Z", autoSSLInstalled("alice", "s1.a.example.com"))
	full("few domains again", false)
	h.hosts("s1.a.example.com: alice", "s9.a.example.com: alice", "b.example.com: bob", "new.example.net: bob")
	h.run("2026-01-05T00:00:00Z", autoSSLInstalled("alice", "s9.a.example.com"))
	h.wantCertificates("new domain after that", "s9.a.example.com")
}

func TestAutoSSLUnreadableRunIsRetried(t *testing.T) {
	h := autoSSLHost(t, "a.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("a.example.com: alice", "b.example.com: bob")
	if err := os.MkdirAll(filepath.Join(h.root, autoSSLTestDir, "2026-01-02T00:00:00Z"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, _, incomplete := h.certificates(); !incomplete || len(got) != 0 {
		t.Fatalf("run without a log: domains %q, incomplete %v", got, incomplete)
	}
	h.run("2026-01-02T00:00:00Z", autoSSLInstalled("bob", "b.example.com"))
	h.remove("/etc/userdomains")
	if got, _, incomplete := h.certificates(); !incomplete || len(got) != 0 {
		t.Fatalf("no domain map: domains %q, incomplete %v", got, incomplete)
	}
	h.hosts("a.example.com: alice", "b.example.com: bob")
	h.wantCertificates("both readable", "b.example.com")
}
