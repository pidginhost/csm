package daemon

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// writeFuzzFile puts one input in a file, for parsers that open their own.
func writeFuzzFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireAddrOrEmpty(t *testing.T, ip string) {
	t.Helper()
	if _, err := netip.ParseAddr(ip); ip != "" && err != nil {
		t.Fatalf("%q is not an address", ip)
	}
}

func FuzzKernelEventDecoders(f *testing.F) {
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0}, 400))
	f.Add(bytes.Repeat([]byte{2, 0, 0, 0}, 100))
	f.Add(bytes.Repeat([]byte{10, 0, 0, 0}, 100))
	f.Add(bytes.Repeat([]byte("sh\x00/"), 100))
	f.Fuzz(func(t *testing.T, b []byte) {
		texts := []string{}
		connection, err := decodeConnectionEvent(b)
		if (err == nil) && len(b) < connectionEventSize {
			t.Fatal("accepted a short connection event")
		}
		if err == nil && len(connection.DstIP) != 4 && len(connection.DstIP) != 16 {
			t.Fatalf("destination of %d bytes", len(connection.DstIP))
		}
		texts = append(texts, connection.Comm)
		exec, err := decodeExecEvent(b)
		if err == nil && len(b) < execEventSize {
			t.Fatal("accepted a short exec event")
		}
		texts = append(texts, exec.Comm, exec.ParentComm, exec.Filename)
		file, err := decodeSensitiveFileEvent(b)
		if err == nil && len(b) < sensitiveFileEventSize {
			t.Fatal("accepted a short file event")
		}
		texts = append(texts, file.Comm)
		root, err := decodeUnexplainedRootEvent(b)
		if err == nil && len(b) < unexplainedRootEventSize {
			t.Fatal("accepted a short root event")
		}
		texts = append(texts, root.Comm, root.ParentComm, root.Exe)
		for _, text := range texts {
			if strings.ContainsRune(text, 0) {
				t.Fatalf("text runs past its terminator: %q", text)
			}
		}
	})
}

func FuzzMountinfo(f *testing.F) {
	const line = "36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw\n"
	f.Add(line, "/home/alice/a b")
	f.Add(line, "/home/alice/a\u00a0b")
	f.Add(line+"broken", "/home/alice/tab\there")
	f.Add("1 2 x:y / /", `/home/alice/back\slash\040`)
	f.Add("1 2 4294967296:0 / /", "\n")
	f.Fuzz(func(t *testing.T, text, path string) {
		mounts, err := parseMountinfo(strings.NewReader(text))
		lines := strings.Count(text, "\n")
		if text != "" && !strings.HasSuffix(text, "\n") {
			lines++
		}
		if err == nil && len(mounts) != lines {
			t.Fatalf("%d mounts from %d lines", len(mounts), lines)
		}
		// What the kernel escapes comes back unchanged.
		escaped := strings.NewReplacer(" ", `\040`, "\t", `\011`, "\n", `\012`, `\`, `\134`).Replace(path)
		if got := unescapeMountinfo(escaped); got != path {
			t.Fatalf("unescape(%q) = %q, want %q", escaped, got, path)
		}
		if len(escaped) <= 4096 {
			bind := "41 22 8:2 /user" + escaped + " /var/cage" + escaped + " rw - ext4 /dev/root rw\n"
			got, err := parseMountinfo(strings.NewReader(bind))
			if err != nil || len(got) != 1 || got[0].Root != "/user"+path || got[0].MountPoint != "/var/cage"+path {
				t.Fatal("bind mount paths changed")
			}
		}
	})
}

func FuzzEximLogFields(f *testing.F) {
	for _, line := range []string{
		"2026-04-29 12:00:01 1abc-DEF-01 <= a@site.example H=mail.site.example (helo) [192.0.2.1]:25 P=esmtps",
		"2026-04-29 12:00:01 H=(H=x) [2001:db8::1] rejected",
		"2026-04-29 12:00:01 Domain site.example has exceeded the max defers",
		"2026-04-29 12:00:01 SMTP connection from [192.0.2.1]:4 (TCP/IP connection count = 1)",
		"2026-04-29 12:00:01 1abc-DEF-01 Message is frozen",
		"H=", "Domain ", "SMTP connection from ", "",
	} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		if host := extractEximHostname(line); strings.ContainsAny(host, " \t(") || !strings.Contains(line, host) {
			t.Fatalf("host %q from %q", host, line)
		}
		if domain := extractEximDomain(line); !strings.Contains(line, domain) {
			t.Fatalf("domain %q from %q", domain, line)
		}
		requireAddrOrEmpty(t, parseEximSMTPConnectIP(line))
		action := strings.Fields(line)
		frozen := strings.Contains(strings.ToLower(line), "frozen")
		if event := parseEximFrozenAction(action); event != eximFrozenEventNone && !frozen {
			t.Fatalf("event %v from %q", event, line)
		}
	})
}

func FuzzMailAccountFields(f *testing.F) {
	f.Add("Apr 29 12:00:01 host dovecot: imap-login: Login: user=<a@site.example>, method=PLAIN, rip=192.0.2.1, lip=192.0.2.2")
	f.Add("Apr 29 12:00:01 host dovecot: imap-login: Disconnected (auth failed, 1 attempts): user=<rip=198.51.100.1>, rip=192.0.2.1")
	f.Add("Apr 29 12:00:01 host postfix/smtpd[1]: 1: client=x[192.0.2.1], sasl_method=LOGIN, sasl_username=a@site.example")
	f.Add("a@b@site.example")
	f.Add("@")
	f.Add("")
	var extractors []*AccountExtractor
	for _, spec := range []string{"", "builtin:postfix-sasl", `regex:user=<([^>]*)>`} {
		e, err := NewAccountExtractor(spec)
		if err != nil {
			f.Fatal(err)
		}
		extractors = append(extractors, e)
	}
	f.Fuzz(func(t *testing.T, line string) {
		for _, e := range extractors {
			ip, account, _ := e.extractMailLoginEvent(line)
			requireAddrOrEmpty(t, ip)
			if !strings.Contains(line, account) {
				t.Fatalf("account %q from %q", account, line)
			}
		}
		if got := extractors[1].Extract(line); strings.ContainsAny(got, " ,\t\n") {
			t.Fatalf("SASL account %q holds a delimiter", got)
		}
		if domain := extractDomainFromEmail(line); domain != "" && !strings.HasSuffix(line, "@"+domain) {
			t.Fatalf("domain %q of %q", domain, line)
		}
		mailbox, domain, tenant := splitMailAccount(line)
		if mailbox+tenant != line || (tenant != "" && domain != "") {
			t.Fatalf("split %q into %q, %q, %q", line, mailbox, domain, tenant)
		}
	})
}

func FuzzSessionLineForHijack(f *testing.F) {
	const at = "[2026-04-29 12:00:01 +0000] info "
	f.Add(at+"[whostmgr] 192.0.2.1 PURGE alice:tok password_change", at+"[cpaneld] 192.0.2.2 NEW alice:tok address=192.0.2.2")
	f.Add(at+"[whostmgr] 127.0.0.1 PURGE alice:tok password_change", "")
	f.Add("[", "]")
	f.Fuzz(func(t *testing.T, change, login string) {
		found := make(chan alert.Finding, 8)
		detector := NewPasswordHijackDetector(&config.Config{}, found, make(chan struct{}))
		ParseSessionLineForHijack(change, detector)
		ParseSessionLineForHijack(login, detector)
		close(found)
		for finding := range found {
			requireAddrOrEmpty(t, finding.SourceIP)
			if finding.TenantID != "" && !strings.Contains(change+login, finding.TenantID) {
				t.Fatalf("account %q is not in the log", finding.TenantID)
			}
		}
	})
}

func FuzzPAMEvents(f *testing.F) {
	const logins = "OK ip=192.0.2.1 user=alice service=sshd\nOK ip=192.0.2.2 user=bob service=sshd\n"
	f.Add([]byte(logins))
	f.Add([]byte("FAIL ip=192.0.2.1 user=root service=sshd pid=1 ts=1\nOK ip=192.0.2.1 user=root service=sshd\n"))
	f.Add([]byte("OK ip=::ffff:192.0.2.1 ip=- user=\n"))
	f.Add([]byte("OK ip=fe80::1%eth0 user=a\n\x00\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		found := make(chan alert.Finding, 1)
		p := &PAMListener{cfg: &config.Config{}, failures: map[string]*pamFailureTracker{}, alertCh: found}
		// A line can emit multiple findings. Drain while the parser runs.
		go func() {
			defer close(found)
			p.readEvents(bytes.NewReader(data))
		}()
		count := 0
		for finding := range found {
			if addr, err := netip.ParseAddr(finding.SourceIP); err != nil || addr.IsLoopback() || addr.Is4In6() || addr.Zone() != "" {
				t.Errorf("finding for address %q", finding.SourceIP)
			}
			count++
		}
		if string(data) == logins && count != 2 {
			t.Fatal("missing login findings")
		}
	})
}

func FuzzStagedPackagePath(f *testing.F) {
	const up = "/home/alice/public_html/wp-content/upgrade/"
	f.Add(up + "kit.1.2/kit/kit.php")
	f.Add(up + "kit.php")
	f.Add(up + "/kit/kit.php")
	f.Add("/home/alice/public_html/wp-content/plugins/kit/wp-content/upgrade/a/b/c.php")
	f.Fuzz(func(t *testing.T, path string) {
		pkg := parseWPStagedPackage(path)
		if pkg == (wpStagedPackage{}) {
			return
		}
		if !strings.HasPrefix(path, pkg.dir+"/"+pkg.unpacked+"/") || !strings.HasPrefix(pkg.dir, pkg.wpRoot+"/wp-content/upgrade/") {
			t.Fatalf("package %+v of %q", pkg, path)
		}
	})
}

func FuzzAccountDomainFiles(f *testing.F) {
	f.Add([]byte("main_domain: site.example\naddon_domains:\n  shop.example: shop.site.example\nparked_domains: [b.example]\nsub_domains:\n  - c.site.example\n"))
	f.Add([]byte("addon_domains: []\n"))
	f.Add([]byte("a: &a [*a, *a]\n"))
	f.Add([]byte("site.example: alice\nshop.example: bob\n: \n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "alice"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "alice", "main"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		domains, err := newUserDomainsResolverWithRoot(root, time.Minute).read("alice")
		if err != nil && len(domains) != 0 {
			t.Fatalf("%d domains with error %v", len(domains), err)
		}
		for domain := range domains {
			if strings.TrimSpace(domain) == "" {
				t.Fatal("an empty domain")
			}
		}
		withUserdomainsPath(t, filepath.Join(root, "alice", "main"))
		if user := lookupCPanelUser("site.example"); !bytes.Contains(data, []byte(user)) {
			t.Fatalf("user %q is not in the file", user)
		}
	})
}

func FuzzValiasFile(f *testing.F) {
	f.Add([]byte("info: a@other.example, |/usr/bin/x\n*: :fail: no\n"))
	f.Add([]byte("a: /dev/null\n\"b\": \"|/bin/sh -c 'x, y'\"\n"))
	f.Add([]byte(": ,,\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := writeFuzzFile(t, "site.example", data)
		local := map[string]bool{"site.example": true}
		all := parseValiasFileForFindings(path, "site.example", local, nil)
		narrow := parseValiasFileForFindingsFiltered(path, "site.example", local, nil, false)
		// Leaving out external forwarders never hides a pipe.
		pipes := func(findings []alert.Finding) int {
			return len(slices.DeleteFunc(findings, func(f alert.Finding) bool { return f.Check != "email_pipe_forwarder" }))
		}
		if len(narrow) > len(all) || pipes(narrow) != pipes(all) {
			t.Fatalf("%d findings without external ones, %d with", len(narrow), len(all))
		}
	})
}

func FuzzCPanelMailboxReply(f *testing.F) {
	f.Add([]byte(`{"result":{"status":1,"data":[{"email":"a@site.example","suspended_login":1,"suspended_outgoing":"0"}]}}`))
	f.Add([]byte(`{"result":{"status":1,"data":[{"email":"a@site.example"}]}}`))
	f.Add([]byte(`{"result":{"status":0,"errors":["no"]}}`))
	f.Add([]byte(`{"result":{"status":1,"data":[{"email":"a","suspended_login":[],"suspended_outgoing":{}}]}}`))
	prev := uapiExec
	f.Cleanup(func() { uapiExec = prev })
	f.Fuzz(func(t *testing.T, reply []byte) {
		uapiExec = func(context.Context, ...string) ([]byte, error) { return reply, nil }
		flags, err := cpanelMailboxFlags("alice")
		if (err == nil) != (flags != nil) {
			t.Fatalf("flags %v with error %v", flags, err)
		}
		if uapiResultError(reply) != nil && err == nil {
			t.Fatal("a refused call returned a listing")
		}
	})
}

func FuzzEximHistoryScans(f *testing.F) {
	at := time.Date(2026, 4, 29, 12, 30, 0, 0, time.Local)
	const local = "2026-04-29 12:00:01 1abc-DEF-01 <= info@site.example U=exampleuser P=local S=900 for buyer@example.net\n"
	const relay = "2026-04-29 12:00:01 1abc-DEF-02 <= a@site.example H=x.compute.amazonaws.com [192.0.2.1]:4 P=esmtpsa A=dovecot_login:a@site.example S=9 for b@example.net\n"
	f.Add(local + local + relay)
	f.Add(strings.Repeat(relay, 30))
	f.Add("2026-04-29 12:00:01 1abc-DEF-01 Completed\n\x00")
	f.Add(strings.Repeat("a", 70<<10) + "\n" + local)
	f.Fuzz(func(t *testing.T, log string) {
		path2bTestHost(t)
		path := writeFuzzFile(t, "exim_mainlog", []byte(log))
		eng := newEvaluator(nil, nil, newPerAccountWindow(5000), defaultPHPRelayCfg(), nil)
		eng.SetEffectiveAccountLimit(2)
		ScanEximHistoryForPHPRelayAccountVolume(t.Context(), path, eng, at, func(found alert.Finding) {
			if (found.CPUser != "exampleuser" && found.CPUser != "acct") || !strings.Contains(log, "U="+found.CPUser) {
				t.Fatalf("finding for %q", found.CPUser)
			}
		})
		for line := range strings.Lines(log) {
			for _, found := range eng.parsePHPRelayAccountVolume(line, at) {
				if !strings.Contains(line, "U="+found.CPUser) {
					t.Fatalf("finding for %q from %q", found.CPUser, line)
				}
			}
		}
		for _, found := range ScanEximHistoryForCloudRelay(&config.Config{}, path, at, 24*time.Hour) {
			requireAddrOrEmpty(t, found.SourceIP)
		}
	})
}

func FuzzDomlogStaffRequest(f *testing.F) {
	now := time.Date(2026, 4, 29, 12, 30, 0, 0, time.UTC)
	const line = `192.0.2.1 - - [29/Apr/2026:12:29:00 +0000] "POST /wp-admin/post.php HTTP/1.1" 200 5 "-" "x"` + "\n"
	f.Add([]byte(line))
	f.Add([]byte(strings.Repeat("a", formRelayDomlogLine+1) + "\n" + line))
	f.Add([]byte("192.0.2.1 [\n"))
	f.Fuzz(func(t *testing.T, log []byte) {
		seen := domlogStaffSeenAt(writeFuzzFile(t, "site.example", log), formRelayKey("192.0.2.1"), now)
		if !seen.IsZero() && (seen.After(now) || seen.Before(now.Add(-formRelayStaffTTL))) {
			t.Fatalf("seen at %v", seen)
		}
	})
}

func FuzzLogWatcherLines(f *testing.F) {
	f.Add([]byte("one\ntwo\r\n\nthree"))
	f.Add([]byte("\x00\xff\n"))
	f.Add(append(bytes.Repeat([]byte("a"), logWatcherMaxLineBytes+1), "\nlast\n"...))
	f.Fuzz(func(t *testing.T, log []byte) {
		path := writeFuzzFile(t, "log", nil)
		var got []string
		w, err := NewLogWatcher(path, &config.Config{}, func(line string, _ *config.Config) []alert.Finding {
			got = append(got, line)
			return nil
		}, make(chan alert.Finding, 1))
		if err != nil {
			t.Fatal(err)
		}
		defer w.Stop()
		if err = os.WriteFile(path, log, 0o600); err != nil {
			t.Fatal(err)
		}
		w.readNewLines()
		for _, line := range got {
			if strings.Contains(line, "\n") || len(line) > logWatcherMaxLineBytes || !bytes.Contains(log, []byte(line)) {
				t.Fatalf("delivered %d bytes that are no line of the log", len(line))
			}
		}
	})
}
