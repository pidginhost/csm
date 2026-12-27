package checks

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// Log lines a client fills in, and replies of services and feeds.

func fuzzReply(status int, header, value string, body []byte) *http.Client {
	return newHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if header != "" {
			w.Header().Set(header, value)
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
}

func FuzzKernelAuditLine(f *testing.F) {
	f.Add("python3", " uid=0")
	f.Add("x uid=0", "")
	f.Add("a\" uid=0 b", "\ntype=SYSCALL ")
	f.Fuzz(func(t *testing.T, name, line string) {
		// The kernel writes a name with a space, quote or control byte as hex.
		comm := `"` + name + `"`
		if strings.ContainsFunc(name, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '"' }) {
			comm = hex.EncodeToString([]byte(name))
		}
		event, ok := ParseAFAlgEventLine(`type=SYSCALL msg=audit(1766570000.123:42): arch=c000003e pid=77 auid=1001 uid=1002 comm=` + comm + ` exe="/usr/bin/python3" key="csm_af_alg_socket"`)
		if !ok || event.UID != "1002" || event.AUID != "1001" || event.PID != "77" || event.Exe != "/usr/bin/python3" || event.Serial != "42" {
			t.Errorf("event %+v, ok = %v", event, ok)
		}
		if event, ok = ParseAFAlgEventLine(line); !ok && event != (AFAlgEvent{}) {
			t.Errorf("refused line gave %+v", event)
		}
	})
}

func FuzzAPITokenLogLine(f *testing.F) {
	f.Add("GET /json-api/listaccts?user=x HTTP/1.1")
	f.Add("GET /x'], Host: ['192.0.2.9'] HTTP/1.1")
	f.Add("GET")
	f.Fuzz(func(t *testing.T, request string) {
		line := `[2026-12-24 10:01:10 +0200] info [whostmgrd] Host: ['203.0.113.5'] HTTP Status: ['200'], User: ['root'], Token Name: ['x'], Request: ['` + request + `']`
		if host := extractAPITokensHost(line); host != "203.0.113.5" {
			t.Errorf("host %q", host)
		}
		if path := extractAPITokensRequestPath(line); strings.ContainsAny(path, "? \t\n") || !strings.Contains(request, path) {
			t.Errorf("path %q", path)
		}
		if host := extractAPITokensHost(request); !strings.Contains(request, host) {
			t.Errorf("host %q", host)
		}
		_, _ = apiTokensRequestAccount(line)
		named := `Request: ['GET /json-api/passwd?user=` + url.QueryEscape(request)
		if account, ok := apiTokensRequestAccount(named + ` HTTP/1.1']`); account != request || ok != (request != "") {
			t.Errorf("account %q, want %q", account, request)
		}
		if account, ok := apiTokensRequestAccount(named + `&username=other HTTP/1.1']`); account != "" || ok {
			t.Errorf("two names gave account %q", account)
		}
	})
}

func FuzzDomlogScans(f *testing.F) {
	hour := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	loopback := wpLoopbackLine{ip: "127.0.0.1", at: hour, method: "POST", uri: "/wp-cron.php", status: 200, ua: "WordPress/6.7; https://site.example"}
	f.Add(`192.0.2.1 - - [24/Dec/2026:10:00:00 +0000] "GET /a?b HTTP/1.1" 200 1 "https://other.example/" "Mozilla/5.0"`)
	f.Add(`192.0.2.1 - - [24/Dec/2026:10:00:00 +0000] "GET /` + strings.Repeat("a", 5000) + ` HTTP/1.1" 404 1 "-" "x"`)
	f.Add(loopback.String())
	f.Add(strings.Repeat("a", wpLoopbackMaxLineBytes+1))
	f.Add("\n\x00\"")
	f.Fuzz(func(t *testing.T, line string) {
		if record, _ := parseDomlogScanRecord(line); len(record.URI) > accessLogURILimit || record.fullURI != "" && !strings.HasPrefix(record.fullURI, record.URI) {
			t.Errorf("URI of %d bytes", len(record.URI))
		}
		if record, ok := ParseCrawlLogLine(line, []string{"site.example"}); !ok && record != (CrawlLogRecord{}) {
			t.Errorf("refused line gave %+v", record)
		}
		path := fuzzFile(t, "domlog", []byte(line+"\n"+loopback.String()+"\n"))
		log, ok := followWPLoopbackLog(context.Background(), path, nil, hour)
		if !ok {
			t.Fatal("the log was not read")
		}
		counted := 0
		for _, job := range log.Jobs {
			if job.Target == wpLoopbackTarget(loopback.uri) {
				counted += job.Hours[hour.Unix()][0]
			}
		}
		if info, err := os.Stat(path); err != nil || log.Follow.Offset != info.Size() || counted == 0 {
			t.Errorf("offset %d, %d requests, err = %v", log.Follow.Offset, counted, err)
		}
		again, ok := followWPLoopbackLog(context.Background(), path, log, hour)
		if !ok || again.Follow != log.Follow || len(again.Jobs) != len(log.Jobs) {
			t.Error("reading on without new lines changed the result")
		}
	})
}

func FuzzLogRecordOffsets(f *testing.F) {
	f.Add([]byte("one\r\ntwo\nthree"), 2)
	f.Add([]byte("\n\n\x00\n"), 0)
	f.Fuzz(func(t *testing.T, data []byte, keep int) {
		const base = 1000
		records, err := readAllRecords(bytes.NewReader(data), base, keep)
		if err != nil || len(records) > max(keep, 0) {
			t.Fatalf("%d records, err = %v", len(records), err)
		}
		// The offset identifies the evidence of a finding.
		for _, record := range records {
			if !bytes.HasPrefix(data[record.offset-base:], []byte(record.text)) || record.unterminated && !bytes.HasSuffix(bytes.TrimSuffix(data, []byte("\r")), []byte(record.text)) {
				t.Errorf("record %q is not at %d", record.text, record.offset)
			}
		}
	})
}

func FuzzModSecLogFiles(f *testing.F) {
	f.Add([]byte("--0a1b2c3d-A--\n[24/Dec/2026:10:00:00 +0000] x 192.0.2.1 5 192.0.2.2 80\n--0a1b2c3d-H--\nMessage: Access denied with code 403 (phase 2). [id \"900100\"]\n--0a1b2c3d-Z--\n"))
	f.Add([]byte("[Thu Dec 24 10:00:00.000001 2026] [:error] [pid 1] [client 192.0.2.1:5] ModSecurity: Access denied with code 403 (phase 2). [id \"900100\"]\n"))
	f.Add([]byte("--0a1b2c3d-A--\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := fuzzFile(t, "modsec_audit.log", data)
		for _, errorLog := range []bool{false, true} {
			counts, newest, _ := readModSecDenials(context.Background(), path, errorLog)
			for ip, count := range counts {
				if net.ParseIP(ip) == nil || count <= 0 {
					t.Errorf("%d denials of %q", count, ip)
				}
			}
			for ip := range newest {
				if counts[ip] == 0 {
					t.Errorf("a record of %q without a denial", ip)
				}
			}
		}
	})
}

func FuzzAutoSSLLog(f *testing.F) {
	st, err := state.Open(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = st.Close() })
	f.Add([]byte("Certificate for site.example issued\nnothing\ncertificate INSTALLED\n"))
	f.Add([]byte("installed onto “alice”’s website “www.gone.example.com”.\nissued “münchen.example.net”\n"))
	f.Add([]byte("installed\x00\xff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		const dir = "/var/cpanel/logs/autossl"
		path := fuzzFile(t, "1", data)
		withMockOS(t, &mockOS{
			readDir: func(string) ([]os.DirEntry, error) {
				info, statErr := os.Stat(path)
				return []os.DirEntry{fs.FileInfoToDirEntry(info)}, statErr
			},
			readFile: func(string) ([]byte, error) { return []byte("site.example: alice\nold.example: alice\n"), nil },
			stat:     func(string) (os.FileInfo, error) { return os.Stat(path) },
			open: func(name string) (*os.File, error) {
				if name != dir+"/1" {
					return nil, os.ErrNotExist
				}
				return os.Open(path)
			},
		})
		st.SetRaw("_ssl_autossl_count", `{"domains":{"alice":{"old.example":0}}}`)
		found := CheckSSLCertIssuance(context.Background(), &config.Config{}, st)
		if len(found) > 2*(maxAutoSSLFindings+1) {
			t.Errorf("%d findings from one log", len(found))
		}
		for _, finding := range found {
			lower := strings.ToLower(finding.Details)
			counted := finding.Domain == "" && strings.Contains(finding.Message, " more new domains of ")
			if len(finding.Details) > 303 || finding.Domain == "old.example" || !counted && !strings.HasSuffix(finding.Details, "...") && !strings.Contains(lower, "issued") && !strings.Contains(lower, "installed") {
				t.Errorf("finding %q", finding.Details)
			}
		}
		if again := CheckSSLCertIssuance(context.Background(), &config.Config{}, st); len(again) != 0 {
			t.Errorf("%d findings are reported twice", len(again))
		}
	})
}

func FuzzPHPInfoReply(f *testing.F) {
	page := []byte("<html><title>phpinfo()</title><h1 class=\"p\">PHP Version 8.2.1</h1></html>")
	f.Add(200, "", page)
	f.Add(206, "", page)
	f.Add(200, "gzip", []byte("\x1f\x8b\x08\x00"))
	f.Add(200, "br", []byte("x"))
	f.Add(404, "", []byte("x"))
	f.Fuzz(func(t *testing.T, status int, encoding string, body []byte) {
		if status < 200 || status > 599 {
			return
		}
		got, complete := fetchPHPInfoBodyWithClient(context.Background(), fuzzReply(status, "Content-Encoding", encoding, body), localHTTPTestURL)
		if len(got) > phpinfoBodyReadMax || !complete && got != nil || got != nil && status != http.StatusOK && status != http.StatusPartialContent {
			t.Errorf("status %d: %d bytes, complete = %v", status, len(got), complete)
		}
		if status == http.StatusOK && encoding == "" && (!complete || !bytes.HasPrefix(body, got)) {
			t.Errorf("plain page: %d bytes, complete = %v", len(got), complete)
		}
	})
}

func FuzzReputationReplies(f *testing.F) {
	f.Add(200, []byte(`{"data":{"abuseConfidenceScore":90,"usageType":"Data Center","isp":"Example","totalReports":3}}`))
	f.Add(200, []byte(`{"errors":[{"detail":"no"}]}`))
	f.Add(200, []byte("# list\n192.0.2.7\n198.51.100.0/24 ; x\n2001:db8::1 # y\n/\n;"))
	f.Add(200, []byte(`{"version":"1.2","tested":"6.7"}`))
	f.Add(429, []byte(`{}`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		if status < 200 || status > 599 {
			return
		}
		score, category, err := queryAbuseIPDB(fuzzReply(status, "", "", body), "192.0.2.1", "test", nil)
		if err != nil && (score != 0 || category != "") || err == nil && status != http.StatusOK {
			t.Errorf("status %d: score %d, %q, err = %v", status, score, category, err)
		}
		ips, nets, err := downloadFeed(fuzzReply(status, "", "", append(slices.Clone(body), "\n198.51.100.9\n"...)), localHTTPTestURL)
		if err != nil && len(ips)+len(nets) != 0 || err == nil && (status != http.StatusOK || !slices.Contains(ips, "198.51.100.9")) {
			t.Errorf("status %d: %d addresses, err = %v", status, len(ips), err)
		}
		for _, ip := range ips {
			if net.ParseIP(ip) == nil {
				t.Errorf("address %q", ip)
			}
		}
		if info, err := parseWPOrgPluginResponse(body); err != nil && info != (store.PluginInfo{}) || err == nil && !json.Valid(body) {
			t.Errorf("plugin %+v, err = %v", info, err)
		}
	})
}

func FuzzRepositoryIndex(f *testing.F) {
	f.Add([]byte(`<repomd><data type="updateinfo"><location href="repodata/updateinfo.xml.gz"/></data></repomd>`))
	f.Add([]byte(`<repomd><data type="updateinfo"><location href="repodata/../../x"/></data></repomd>`))
	f.Add([]byte(`<repomd><data type="primary"><location href="repodata/p"/></data></repomd>`))
	f.Add([]byte(`<repomd>`))
	f.Fuzz(func(t *testing.T, index []byte) {
		dir := filepath.Dir(fuzzFile(t, "repomd.xml", index))
		if ok, err := hasUpdateInfo(dir); ok {
			t.Errorf("advisories without a file, err = %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "updateinfo.xml.gz"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if ok, err := hasUpdateInfo(dir); ok && (err != nil || !bytes.Contains(index, []byte("updateinfo"))) {
			t.Errorf("advisories accepted, err = %v", err)
		}
	})
}

func FuzzWPCLIReplies(f *testing.F) {
	f.Add([]byte("https://site.example\n"), []byte(`[{"name":"a","status":"active","version":"1.0","update_version":"1.1"}]`))
	f.Add([]byte(""), []byte(`[{"name":1}]`))
	f.Add([]byte("\x00"), []byte("Warning: x\n[]"))
	f.Fuzz(func(t *testing.T, url, plugins []byte) {
		root := filepath.Join(t.TempDir(), "home")
		withAccountHomeRoots(t, root)
		withWPTestLogin(t, "alice")
		wpConfig := filepath.Join(root, "alice", "public_html", "wp-config.php")
		if err := os.MkdirAll(filepath.Dir(wpConfig), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wpConfig, []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
		withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if strings.Contains(fmt.Sprint(args), "option get siteurl") {
				return url, nil
			}
			return append([]byte{}, plugins...), nil
		}})
		site, err := inventoryWPSiteWithDomain(context.Background(), wpConfig, true)
		if err != nil {
			if site.Account != "" || len(site.Plugins) != 0 {
				t.Errorf("failed inventory gave %+v", site)
			}
			return
		}
		var listed []json.RawMessage
		if json.Unmarshal(plugins, &listed) != nil || len(listed) != len(site.Plugins) || site.Account != "alice" || site.Domain == "" {
			t.Errorf("inventory %+v", site)
		}
	})
}
