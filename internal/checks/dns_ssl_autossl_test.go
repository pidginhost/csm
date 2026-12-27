package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

const autoSSLTestDir = "/var/cpanel/logs/autossl/"

const autoSSLStamp = "[2026-01-02T05:12:20Z]\t"

// autoSSLRenew is the line that starts the work on websites, each given with
// the names asked for: "website: name name".
func autoSSLRenew(groups ...string) string {
	list, last := "certificate for ("+groups[0]+")", len(groups)-1
	switch {
	case last == 1:
		list = "certificates for (" + groups[0] + ") and (" + groups[1] + ")"
	case last > 1:
		list = "certificates for (" + strings.Join(groups[:last], "), (") + "), and (" + groups[last] + ")"
	}
	return autoSSLStamp + "The system will attempt to renew the SSL " + list + ".\n"
}

// autoSSLCertificate names two domains at most, as cPanel does.
func autoSSLCertificate(names ...string) string {
	list := "“" + names[0] + "” only"
	switch {
	case len(names) == 2:
		list = "“" + names[0] + "” and “" + names[1] + "”"
	case len(names) > 2:
		list = fmt.Sprintf("“%s” and %d other domains", names[0], len(names)-1)
	}
	return autoSSLStamp + "Certificate #1: " + list + "\n" +
		autoSSLStamp + "Reusing certificate order from DCV (Domain Control Validation) …\n"
}

func autoSSLInstall(website, result string) string {
	return autoSSLStamp + "Installing “" + website + "”’s new certificate …\n" + autoSSLStamp + "\t" + result + "\n"
}

func autoSSLCompleted(account string) string {
	return autoSSLStamp + "The system has completed “" + account + "”’s AutoSSL check.\n"
}

// autoSSLLog is the part of a run that ends with result, for a certificate of
// website that also names the aliases.
func autoSSLLog(account, website, result string, aliases ...string) string {
	names := append([]string{website}, aliases...)
	return autoSSLRenew(website+": "+strings.Join(names, " ")) + autoSSLCertificate(names...) +
		autoSSLInstall(website, result) + autoSSLCompleted(account)
}

func autoSSLInstalled(account, website string, aliases ...string) string {
	return autoSSLLog(account, website, "Success!", aliases...)
}

// autoSSLHost is a cPanel host that hosts domains, given as "domain: account".
func autoSSLHost(t *testing.T, domains ...string) *trackedHost {
	t.Helper()
	h := newTrackedHost(t)
	h.hosts(domains...)
	h.run("2026-01-01T00:00:00Z", autoSSLCompleted("alice"))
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
	if f := found[0]; f.Check != "ssl_cert_issued" || f.TenantID != "bob" || !strings.Contains(f.Message, "new.example.com") || !strings.Contains(f.Details, "website new.example.com.") {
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
	for scan, want := range [][]string{{"b.example.com"}, nil} {
		if got, _, incomplete := h.certificates(); !incomplete || !slices.Equal(got, want) {
			t.Fatalf("half a line, scan %d: domains %q, incomplete %v, want %q", scan, got, incomplete, want)
		}
	}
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

// Only a confirmed installation is a certificate. These lines speak about
// certificates that are not there, or are texts of other hosts.
func TestAutoSSLIgnoresOrdinaryLogText(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("old.example.com: alice", "new.example.com: alice")
	h.run("2026-01-02T00:00:00Z", autoSSLStamp+strings.Join([]string{
		"Analyzing “new.example.com” (website) …",
		"\tDefect: NO_SSL: No SSL certificate is installed.",
		"“provider” is authorized to issue certificates for 3 of this user’s 5 domains.",
		"The system will attempt to renew the SSL certificate for (new.example.com: new.example.com www.new.example.com).",
		"\tERROR certificate not issued for “new.example.com”",
		"\tERROR too many certificates (5) already issued for “new.example.com”, see https://ca.example.org/docs/rate-limits/",
		"\tLocal HTTP DCV error (new.example.com): got Installing “new.example.com”’s new certificate …",
		"\tSuccess!",
		"\tImpediment: TOTAL_DCV_FAILURE: Every domain failed DCV.",
		"The system has completed “alice”’s AutoSSL check.",
	}, "\n"+autoSSLStamp)+"\n"+autoSSLInstalled("alice", "old.example.com", "www.old.example.com"))
	h.wantCertificates("renewal beside a failed validation")
	h.run("2026-01-03T00:00:00Z", autoSSLInstalled("alice", "new.example.com"))
	h.wantCertificates("validation passed later", "new.example.com")
}

func TestAutoSSLFailedInstallationIsNoCertificate(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("old.example.com: alice", "new.example.com: alice", "next.example.net: alice")
	// The next website of the same account follows directly.
	failed, _, _ := strings.Cut(autoSSLLog("alice", "new.example.com", "Failed.", "www.new.example.com"), autoSSLStamp+"The system has completed")
	h.run("2026-01-02T00:00:00Z", failed+autoSSLStamp+"\tSuccess!\n"+autoSSLInstalled("alice", "next.example.net"))
	h.wantCertificates("one failed, one installed", "next.example.net")
	h.run("2026-01-03T00:00:00Z", autoSSLInstalled("alice", "new.example.com"))
	h.wantCertificates("installed later", "new.example.com")
}

// An alias joins the certificate of a website CSM already knows.
func TestAutoSSLReportsAliasOfKnownWebsite(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice", "b.example.com: bob")
	h.wantCertificates("first scan")
	h.hosts("old.example.com: alice", "phish.example.net: alice", "waiting.example.org: alice", "b.example.com: bob")
	log := autoSSLInstalled("alice", "old.example.com", "www.old.example.com", "phish.example.net", "www.phish.example.net", "gone.example.net")
	h.run("2026-01-02T00:00:00Z", log+autoSSLInstalled("bob", "b.example.com"))
	got, found, incomplete := h.certificates()
	if incomplete || !slices.Equal(got, []string{"phish.example.net", "gone.example.net"}) {
		t.Fatalf("aliases: domains %q, incomplete %v", got, incomplete)
	}
	for _, f := range found {
		if f.TenantID != "alice" || !strings.Contains(f.Details, "website old.example.com.") {
			t.Errorf("finding %+v", f)
		}
	}
	h.run("2026-03-01T00:00:00Z", log)
	h.wantCertificates("renewal")
}

// cPanel hides names of a certificate behind their number. The line that lists
// the names asked for can be about several websites.
func TestAutoSSLReportsHiddenAlias(t *testing.T) {
	old := "old.example.com: old.example.com www.old.example.com phish.example.net gone.example.net"
	shop, blog := "shop.example.org: www.shop.example.org mail.shop.example.org trap.example.net", "blog.example.org: blog.example.org www.blog.example.org"
	hidden := func(website string) string {
		return autoSSLCertificate(website, "1", "2") + autoSSLInstall(website, "Success!")
	}
	for name, tc := range map[string]struct {
		log  string
		want []string
	}{
		"one website":  {autoSSLRenew(old) + hidden("old.example.com"), []string{"phish.example.net old.example.com alice", "gone.example.net old.example.com alice"}},
		"two websites": {autoSSLRenew(shop, old) + hidden("old.example.com"), []string{"phish.example.net old.example.com alice", "gone.example.net old.example.com alice"}},
		"three websites": {autoSSLRenew(blog, shop, old) + hidden("shop.example.org") + hidden("old.example.com"),
			[]string{"trap.example.net shop.example.org bob", "phish.example.net old.example.com alice", "gone.example.net old.example.com alice"}},
		"last website without a certificate line": {autoSSLRenew(blog, shop) + autoSSLCertificate("blog.example.org", "www.blog.example.org") +
			autoSSLInstall("blog.example.org", "Success!") + autoSSLInstall("shop.example.org", "Success!"), []string{"trap.example.net shop.example.org bob"}},
		"quoted names alone":      {autoSSLRenew(shop) + autoSSLCertificate("shop.example.org", "www.shop.example.org") + autoSSLInstall("shop.example.org", "Success!"), nil},
		"one name":                {autoSSLRenew(shop) + autoSSLCertificate("shop.example.org") + autoSSLInstall("shop.example.org", "Success!"), nil},
		"one new name":            {autoSSLRenew(shop) + autoSSLCertificate("trap.example.net") + autoSSLInstall("shop.example.org", "Success!"), []string{"trap.example.net shop.example.org bob"}},
		"failed installation":     {autoSSLRenew(shop, old) + autoSSLCertificate("old.example.com", "1", "2") + autoSSLInstall("old.example.com", "Failed."), nil},
		"names of an earlier one": {autoSSLRenew(shop) + autoSSLRenew(blog+" mail.blog.example.org") + hidden("blog.example.org"), nil},
	} {
		h := autoSSLHost(t, "old.example.com: alice", "shop.example.org: bob", "blog.example.org: bob")
		h.wantCertificates("first scan")
		h.hosts("old.example.com: alice", "phish.example.net: alice", "shop.example.org: bob", "trap.example.net: bob", "blog.example.org: bob")
		h.run("2026-01-02T00:00:00Z", tc.log+autoSSLCompleted("alice"))
		_, found, incomplete := h.certificates()
		var got []string
		for _, f := range found {
			website := strings.TrimSuffix(f.Details[strings.LastIndex(f.Details, " ")+1:], ".")
			got = append(got, f.Domain+" "+website+" "+f.TenantID)
		}
		if incomplete || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, incomplete %v, want %q", name, got, incomplete, tc.want)
		}
		h.run("2026-03-01T00:00:00Z", tc.log+autoSSLCompleted("alice"))
		h.wantCertificates(name + ", renewal")
	}
}

// More known names than CSM keeps for one website are no gap.
func TestAutoSSLRenewalOfLargeWebsiteStaysSilent(t *testing.T) {
	names := make([]string, 3*maxAutoSSLNames)
	domains := []string{"old.example.com: alice"}
	for i := range names {
		names[i] = fmt.Sprintf("s%d.example.net", i)
		domains = append(domains, names[i]+": alice")
	}
	h := autoSSLHost(t, domains...)
	h.wantCertificates("first scan")
	h.run("2026-01-02T00:00:00Z", autoSSLInstalled("alice", "old.example.com", names...))
	h.wantCertificates("renewal")
	h.hosts(append(domains, "phish.example.org: alice")...)
	h.run("2026-03-01T00:00:00Z", autoSSLInstalled("alice", "old.example.com", append(names, "phish.example.org")...))
	h.wantCertificates("alias joins", "phish.example.org")
}

// A scan can end anywhere in the lines that belong together.
func TestAutoSSLCertificateSplitBetweenScans(t *testing.T) {
	groups := autoSSLRenew("b.example.com: b.example.com", "old.example.com: old.example.com www.old.example.com phish.example.net")
	for form, log := range map[string]string{
		"quoted":  autoSSLInstalled("alice", "old.example.com", "phish.example.net"),
		"hidden":  groups + autoSSLCertificate("old.example.com", "1", "2") + autoSSLInstall("old.example.com", "Success!") + autoSSLCompleted("alice"),
		"no line": groups + autoSSLCertificate("b.example.com") + autoSSLInstall("b.example.com", "Success!") + autoSSLInstall("old.example.com", "Success!") + autoSSLCompleted("alice"),
	} {
		installed := strings.LastIndex(log, "Success!\n") + len("Success!\n")
		for cut := range len(log) {
			whole := cut == 0 || log[cut-1] == '\n'
			if cut%64 != 0 && !whole {
				continue
			}
			h := autoSSLHost(t, "old.example.com: alice", "b.example.com: alice")
			h.wantCertificates("first scan")
			h.hosts("old.example.com: alice", "b.example.com: alice", "phish.example.net: alice")
			var before, after []string
			if cut >= installed {
				before = []string{"phish.example.net"}
			} else {
				after = []string{"phish.example.net"}
			}
			h.run("2026-01-02T00:00:00Z", log[:cut])
			if got, _, incomplete := h.certificates(); incomplete == whole || !slices.Equal(got, before) {
				t.Fatalf("%s, cut at %d: domains %q, incomplete %v", form, cut, got, incomplete)
			}
			h.run("2026-01-02T00:00:00Z", log)
			h.wantCertificates(fmt.Sprintf("%s, rest after %d", form, cut), after...)
		}
	}
}

// The next scan knows whether the names it continues with are all of them.
func TestAutoSSLSplitKeepsWhatIsMissing(t *testing.T) {
	split := func(first, second string) *trackedHost {
		h := autoSSLHost(t, "old.example.com: alice")
		h.wantCertificates("first scan")
		h.hosts("old.example.com: alice", "refused.example.net: alice")
		h.run("2026-01-02T00:00:00Z", first)
		h.wantCertificates("first part")
		h.run("2026-01-02T00:00:00Z", first+second)
		return h
	}
	list := autoSSLRenew("old.example.com: old.example.com www.old.example.com refused.example.net")
	h := split(list+autoSSLCertificate("old.example.com", "www.old.example.com"), autoSSLInstall("old.example.com", "Success!"))
	h.wantCertificates("every name is quoted")
	h = split(strings.Replace(list, " refused.example.net).", " and others).", 1), autoSSLCertificate("old.example.com", "1", "2")+autoSSLInstall("old.example.com", "Success!"))
	if got, _, incomplete := h.certificates(); !incomplete || len(got) != 0 {
		t.Errorf("unknown list: domains %q, incomplete %v", got, incomplete)
	}
}

// Names that were not read leave a visible gap.
func TestAutoSSLUnreadNamesAreAGap(t *testing.T) {
	many := make([]string, maxAutoSSLNames+5)
	for i := range many {
		many[i] = fmt.Sprintf("s%d.example.net", i)
	}
	renewed := autoSSLInstalled("alice", "old.example.com", "phish.example.net")
	hidden := autoSSLInstalled("alice", "old.example.com", "www.old.example.com", "phish.example.net")
	const quoted, group = "“old.example.com” and “phish.example.net”", "(old.example.com: old.example.com www.old.example.com phish.example.net)"
	var listed strings.Builder
	listed.WriteString(autoSSLRenew("old.example.com: " + strings.Join(many, " ")))
	for i, name := range many {
		fmt.Fprintf(&listed, "%sCertificate #%d: “%s” only\n", autoSSLStamp, i+1, name)
	}
	listed.WriteString(autoSSLInstall("old.example.com", "Success!") + autoSSLCompleted("alice"))
	for name, tc := range map[string]struct {
		log      string
		findings int
	}{
		"too many names":        {autoSSLInstalled("alice", "old.example.com", many...), maxAutoSSLFindings + 1},
		"too many quoted names": {listed.String(), maxAutoSSLFindings + 1},
		"too many in two lists": {autoSSLRenew("old.example.com: "+strings.Join(many[:600], " "), "b.example.com: "+strings.Join(many[600:], " ")) +
			autoSSLCertificate("old.example.com", "1", "2") + autoSSLInstall("old.example.com", "Success!") + autoSSLCompleted("alice"), maxAutoSSLFindings + 1},
		// The line before still has the names.
		"long line":    {strings.Replace(renewed, "” and “", "” only"+strings.Repeat(" ", maxLogLineBytes)+"“", 1), 1},
		"no names":     {strings.Replace(renewed, quoted, "2 domains", 1), 1},
		"unknown form": {strings.Replace(renewed, quoted, "“old.example.com” and more", 1), 1},
		"long name":    {strings.Replace(renewed, "“phish.example.net”", "“"+strings.Repeat("a.", 200)+"example.net”", 1), 1},
		// Hidden names that no line lists.
		"other website":      {strings.Replace(hidden, "(old.example.com:", "(b.example.com:", 1), 0},
		"no list":            {hidden[strings.Index(hidden, "\n")+1:], 0},
		"unknown list":       {strings.Replace(hidden, group, group+" or others", 1), 1},
		"long list":          {strings.Replace(hidden, group, group+", (b.example.com:"+strings.Repeat(" b.example.com", maxLogLineBytes/10)+")", 1), 1},
		"long name in list":  {strings.Replace(hidden, " www.", " "+strings.Repeat("a.", 200)+"www.", 1), 1},
		"nothing but result": {autoSSLInstall("old.example.com", "Success!") + autoSSLCompleted("alice"), 0},
	} {
		h := autoSSLHost(t, "old.example.com: alice", "b.example.com: bob")
		h.wantCertificates("first scan")
		h.hosts("old.example.com: alice", "b.example.com: bob", "new.example.org: bob")
		h.run("2026-01-02T00:00:00Z", tc.log+autoSSLInstalled("bob", "new.example.org"))
		got, _, incomplete := h.certificates()
		if !incomplete || len(got) != tc.findings+1 || !slices.Contains(got, "new.example.org") {
			t.Errorf("%s: %d findings, incomplete %v", name, len(got), incomplete)
		}
		if stored := autoSSLStored(t, h).Runs["2026-01-02T00:00:00Z"]; !reflect.DeepEqual(stored, &autoSSLRun{Read: stored.Read}) {
			t.Errorf("%s: finished run keeps %+v", name, stored)
		}
		h.wantCertificates(name + ", next scan")
	}
}

// Only a certificate that needs the list makes an unread one a gap.
func TestAutoSSLUnreadListIsNoGapWhenNamesAreQuoted(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("old.example.com: alice", "phish.example.net: alice")
	h.run("2026-01-02T00:00:00Z", strings.Replace(autoSSLInstalled("alice", "old.example.com", "phish.example.net"), "phish.example.net).", "", 1))
	h.wantCertificates("quoted names", "phish.example.net")
}

func TestAutoSSLIgnoresLinksAndFilesBesideTheRuns(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("first scan")
	h.hosts("old.example.com: alice", "new.example.com: alice")
	h.write(autoSSLTestDir+"notes", autoSSLInstalled("alice", "file.example.com"))
	if err := os.Symlink("2026-01-01T00:00:00Z", filepath.Join(h.root, autoSSLTestDir, "latest")); err != nil {
		t.Fatal(err)
	}
	h.wantCertificates("link and file")
	h.run("2026-01-02T00:00:00Z", autoSSLInstalled("alice", "new.example.com"))
	h.wantCertificates("new run", "new.example.com")
	if stored := autoSSLStored(t, h).Runs; len(stored) != 2 {
		t.Errorf("%d logs tracked, want the 2 runs", len(stored))
	}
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

// The budget can also run out within one certificate.
func TestAutoSSLReadBudgetSplitsCertificate(t *testing.T) {
	previous := autoSSLReadBudget
	t.Cleanup(func() { autoSSLReadBudget = previous })
	log := autoSSLInstalled("alice", "old.example.com", "phish.example.net")
	for budget := int64(150); budget < int64(len(log)); budget += 50 {
		h := autoSSLHost(t, "old.example.com: alice")
		h.wantCertificates("first scan")
		h.hosts("old.example.com: alice", "phish.example.net: alice")
		h.run("2026-01-02T00:00:00Z", log)
		autoSSLReadBudget = budget
		var all []string
		for scan := 1; ; scan++ {
			got, _, incomplete := h.certificates()
			all = append(all, got...)
			if !incomplete {
				break
			}
			if scan == 20 {
				t.Fatalf("budget %d: no end after %d scans", budget, scan)
			}
		}
		if !slices.Equal(all, []string{"phish.example.net"}) {
			t.Errorf("budget %d: domains %q", budget, all)
		}
	}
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

func TestAutoSSLInstallationsAreIndependent(t *testing.T) {
	const a, b = "one.example.com", "two.example.com"
	const x, y = "first.example.net", "second.example.net"
	renew := autoSSLRenew(a+": "+a+" www."+a+" "+x, b+": "+b+" www."+b+" "+y)
	first, second := autoSSLCertificate(a, x), autoSSLCertificate(b, "www."+b)
	for label, tc := range map[string]struct {
		before, after string
		want          []string
	}{
		"failed first":               {first + autoSSLInstall(a, "Failed."), second + autoSSLInstall(b, "Success!"), nil},
		"hidden then quoted":         {autoSSLCertificate(a, "www."+a, x) + autoSSLInstall(a, "Success!"), second + autoSSLInstall(b, "Success!"), []string{x}},
		"both listed before results": {first + second, autoSSLInstall(b, "Success!") + autoSSLInstall(a, "Failed."), nil},
		"only first listed":          {first, autoSSLInstall(b, "Success!") + autoSSLInstall(a, "Failed."), []string{y}},
	} {
		h := autoSSLHost(t, a+": alice", b+": bob")
		h.wantCertificates("baseline")
		h.hosts(a+": alice", b+": bob", x+": alice", y+": bob")
		h.run("run", renew+tc.before)
		got, _, gap := h.certificates()
		h.run("run", renew+tc.before+tc.after)
		rest, _, moreGap := h.certificates()
		if gap || moreGap || !slices.Equal(append(got, rest...), tc.want) {
			t.Errorf("%s: %v then %v, gaps %v %v, want %v", label, got, rest, gap, moreGap, tc.want)
		}
	}
}

func TestAutoSSLRejectsEmbeddedMessages(t *testing.T) {
	const a, x = "old.example.com", "fake.example.net"
	install := autoSSLInstall(x, "Success!")
	for _, log := range []string{
		strings.Replace(install, "certificate …", "certificate … rejected by remote host", 1),
		strings.Replace(install, autoSSLStamp, "[response from remote] ", 1),
		autoSSLRenew(a+": "+a) + autoSSLStamp + "Certificate #1: remote error: “" + x + "” only\n" + autoSSLInstall(a, "Success!"),
		autoSSLStamp + "The system will attempt to renew the SSL certificate for error (" + a + ": " + x + ").\n" + autoSSLInstall(a, "Success!"),
	} {
		h := autoSSLHost(t, a+": alice")
		h.wantCertificates("baseline")
		h.run("run", log)
		if got, _, _ := h.certificates(); len(got) != 0 {
			t.Errorf("reported %q for %q", got, log)
		}
	}
}

func TestAutoSSLRestoredBaselineAndPendingRenewal(t *testing.T) {
	const site = "old.example.com"
	log := autoSSLInstalled("alice", site)
	for _, cut := range []int{strings.Index(log, autoSSLStamp+"\tSuccess!"), len(log)} {
		h := autoSSLHost(t, "kept.example.com: bob")
		if cut < len(log) {
			h.hosts(site+": alice", "kept.example.com: bob")
		}
		h.st.SetRaw("_ssl_autossl_count", "2")
		h.run("run", log[:cut])
		h.wantCertificates("upgrade")
		h.run("run", log)
		h.hosts(site+": alice", "kept.example.com: bob")
		h.wantCertificates("end of prior run")
		h.run("later", log)
		h.wantCertificates("restored domain")
	}
}

func TestAutoSSLCanonicalDomainHistory(t *testing.T) {
	h := autoSSLHost(t, "münchen.example.com: alice", "webmail.site.example.org: bob")
	h.wantCertificates("baseline")
	h.hosts("münchen.example.com: alice")
	h.run("run", autoSSLInstalled("alice", "xn--mnchen-3ya.example.com.")+autoSSLInstalled("bob", "webmail.site.example.org"))
	h.wantCertificates("renewals during restore")
}

func TestAutoSSLServiceAliasOwnershipAtInstallation(t *testing.T) {
	const site, alias = "old.example.com", "mail.old.example.com"
	h := autoSSLHost(t, site+": alice")
	h.wantCertificates("baseline")
	log := autoSSLRenew(site+": "+site+" "+alias) + autoSSLCertificate(site, alias)
	h.run("run", log)
	h.wantCertificates("request")
	h.hosts(site+": alice", alias+": alice")
	h.run("run", log+autoSSLInstall(site, "Success!"))
	h.wantCertificates("alias became a site", alias)
}

func TestAutoSSLIncompleteInstallationIsAGap(t *testing.T) {
	for _, log := range []string{
		autoSSLInstall(strings.Repeat("x.", 130)+"example.org", "Success!"),
		autoSSLRenew("old.example.com: old.example.com") + autoSSLCertificate("old.example.com", "a", "b") + autoSSLInstall("old.example.com", "Success!"),
	} {
		h := autoSSLHost(t, "old.example.com: alice")
		h.wantCertificates("baseline")
		h.run("run", log)
		if got, _, gap := h.certificates(); !gap || len(got) > 0 {
			t.Errorf("got %q gap %t", got, gap)
		}
	}
}

func TestAutoSSLBudgetCannotSplitLongLineIntoMessages(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("baseline")
	previous := autoSSLReadBudget
	t.Cleanup(func() { autoSSLReadBudget = previous })
	autoSSLReadBudget = maxLogLineBytes + 16
	h.run("run", strings.Repeat("x", int(autoSSLReadBudget))+autoSSLInstall("fake.example.net", "Success!")+autoSSLInstalled("bob", "real.example.org"))
	if got, _, gap := h.certificates(); !gap || len(got) > 0 {
		t.Fatalf("got %q gap %t", got, gap)
	}
	h.wantCertificates("next complete line", "real.example.org")
}

func TestAutoSSLBoundsPendingNamesAcrossRuns(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("baseline")
	var groups []string
	for i := range 2500 {
		site := fmt.Sprintf("s%d.example.net", i)
		groups = append(groups, site+": "+site)
	}
	for i := range 24 {
		h.run(fmt.Sprintf("run%d", i), autoSSLRenew(groups...))
	}
	if got, _, gap := h.certificates(); len(got) != 0 || !gap {
		t.Fatalf("overflow: %q, gap %v", got, gap)
	}
	raw, _ := h.st.GetRaw("_ssl_autossl_count")
	if len(raw) > 1<<20 {
		t.Errorf("pending runs retained %d bytes", len(raw))
	}
	h.run("z", autoSSLInstalled("bob", "other.example.org"))
	if got, _, _ := h.certificates(); !slices.Equal(got, []string{"other.example.org"}) {
		t.Errorf("other account got %q", got)
	}
}

func TestAutoSSLFirstRunAfterAbsentDirectory(t *testing.T) {
	h := newTrackedHost(t)
	h.hosts("old.example.com: alice")
	h.wantCertificates("no logs yet")
	h.hosts("old.example.com: alice", "new.example.net: bob")
	h.run("run", autoSSLInstalled("alice", "old.example.com")+autoSSLInstalled("bob", "new.example.net"))
	h.wantCertificates("first run", "new.example.net")
}

func TestAutoSSLRemovedDomainsStayKnownAfterOverflow(t *testing.T) {
	previous := maxAutoSSLDomains
	maxAutoSSLDomains = 3
	t.Cleanup(func() { maxAutoSSLDomains = previous })
	h := autoSSLHost(t, "a.example.com: alice", "b.example.com: alice", "c.example.com: alice")
	h.wantCertificates("baseline")
	h.hosts("a.example.com: alice", "b.example.com: alice", "c.example.com: alice", "d.example.com: alice")
	h.run("run", autoSSLInstalled("alice", "d.example.com"))
	h.certificates()
	h.hosts("a.example.com: alice")
	h.certificates()
	h.hosts("a.example.com: alice", "b.example.com: alice", "x.example.org: bob")
	h.run("next", autoSSLInstalled("alice", "b.example.com")+autoSSLInstalled("bob", "x.example.org"))
	got, _, _ := h.certificates()
	if !slices.Equal(got, []string{"x.example.org"}) {
		t.Fatalf("after pruning: %q", got)
	}
}

func TestAutoSSLUnknownAccountOverflowIsVisible(t *testing.T) {
	previous := maxAutoSSLDomains
	maxAutoSSLDomains = 2
	t.Cleanup(func() { maxAutoSSLDomains = previous })
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("baseline")
	var log string
	for i := range 5 {
		log += autoSSLInstalled("alice", fmt.Sprintf("s%d.example.net", i))
	}
	h.run("run", log)
	h.certificates()
	h.run("next", log)
	got, _, gap := h.certificates()
	if !gap || slices.Contains(got, "s0.example.net") {
		t.Fatalf("renewals %q gap %t", got, gap)
	}
}

func TestAutoSSLGrowingRunCannotStarveOtherAccounts(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice")
	h.wantCertificates("baseline")
	h.hosts("old.example.com: alice", "new.example.org: bob")
	previous := autoSSLReadBudget
	t.Cleanup(func() { autoSSLReadBudget = previous })
	autoSSLReadBudget = 1000
	h.run("b", autoSSLInstalled("bob", "new.example.org"))
	var got []string
	for i := 1; i <= 4; i++ {
		h.run("a", strings.Repeat("ordinary line\n", 100*i))
		domains, _, gap := h.certificates()
		if !gap {
			t.Fatal("no gap with an unread backlog")
		}
		got = append(got, domains...)
	}
	if !slices.Equal(got, []string{"new.example.org"}) {
		t.Fatalf("second account got %q", got)
	}
}

func TestAutoSSLRemovedSiteUsesLastKnownOwner(t *testing.T) {
	h := autoSSLHost(t, "old.example.com: alice", "other.example.org: bob")
	h.wantCertificates("baseline")
	h.hosts("other.example.org: bob")
	h.run("run", autoSSLInstalled("alice", "old.example.com", "gone.example.net"))
	got, found, gap := h.certificates()
	if gap || !slices.Equal(got, []string{"gone.example.net"}) || found[0].TenantID != "alice" {
		t.Fatalf("removed site: %+v gap %v", found, gap)
	}
}

func TestAutoSSLUnfinishedResultCannotLeakNames(t *testing.T) {
	const site = "old.example.com"
	h := autoSSLHost(t, site+": alice")
	h.wantCertificates("baseline")
	log := autoSSLRenew(site+": "+site+" refused.example.net") + autoSSLCertificate(site, "refused.example.net")
	h.run("run", log+strings.Replace(autoSSLInstall(site, "Failed."), autoSSLStamp+"\tFailed.", "Failed.", 1)+autoSSLInstall(site, "Success!"))
	if got, _, gap := h.certificates(); len(got) != 0 || !gap {
		t.Fatalf("got %q gap %v", got, gap)
	}
}

func TestAutoSSLPrunedHistoryFollowsMovedDomain(t *testing.T) {
	previous := maxAutoSSLDomains
	maxAutoSSLDomains = 2
	t.Cleanup(func() { maxAutoSSLDomains = previous })
	h := autoSSLHost(t, "a.example.com: alice", "b.example.com: alice", "c.example.com: alice")
	h.certificates()
	h.hosts("b.example.com: bob", "new.example.org: bob")
	h.run("run", autoSSLInstalled("alice", "a.example.com")+autoSSLInstalled("bob", "b.example.com")+autoSSLInstalled("bob", "new.example.org"))
	got, _, gap := h.certificates()
	if !gap || !slices.Equal(got, []string{"new.example.org"}) {
		t.Fatalf("restored account: got %q gap %v", got, gap)
	}
}

func TestAutoSSLFullHistoryCanRecover(t *testing.T) {
	previous := maxAutoSSLDomains
	maxAutoSSLDomains = 2
	t.Cleanup(func() { maxAutoSSLDomains = previous })
	h := autoSSLHost(t, "a.example.com: alice", "b.example.com: alice", "c.example.com: alice", "d.example.com: alice", "e.example.com: alice")
	h.certificates()
	h.hosts("a.example.com: alice")
	stored := autoSSLStored(t, h)
	expiry := stored.Overflow["alice"].Until - 1
	stored.Overflow["alice"].Until = expiry
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	h.st.SetRaw("_ssl_autossl_count", string(raw))
	h.certificates()
	if got := autoSSLStored(t, h).Overflow["alice"].Until; got != expiry {
		t.Fatalf("quiet scan renewed overflow from %d to %d", expiry, got)
	}
	stored.Overflow["alice"].Until = time.Now().Add(-time.Hour).Unix()
	raw, err = json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	h.st.SetRaw("_ssl_autossl_count", string(raw))
	h.wantCertificates("history expired")
	h.hosts("a.example.com: alice", "new.example.org: alice")
	h.run("run", autoSSLInstalled("alice", "a.example.com")+autoSSLInstalled("alice", "new.example.org"))
	h.wantCertificates("after recovery", "new.example.org")
}

// A host with months of logs must not stay incomplete for many scans after
// the first one.
func TestAutoSSLFirstScanReadsTheHistory(t *testing.T) {
	previous := autoSSLReadBudget
	autoSSLReadBudget = 1000
	t.Cleanup(func() { autoSSLReadBudget = previous })
	h := autoSSLHost(t, "a.example.com: alice")
	h.run("2026-01-02T00:00:00Z", strings.Repeat("filler of one account\n", 300)+autoSSLInstalled("alice", "a.example.com"))
	h.wantCertificates("first scan")
	h.hosts("a.example.com: alice", "new.example.com: alice")
	h.run("2026-01-03T00:00:00Z", autoSSLInstalled("alice", "new.example.com"))
	h.wantCertificates("second scan", "new.example.com")
}
