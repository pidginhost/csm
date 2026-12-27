package checks

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func TestCancelledScanLeavesChangesForRetry(t *testing.T) {
	for _, tc := range trackedCases() {
		switch tc.finding {
		case "ssh_keys", "api_tokens", "kernel_module", "dns_zone_change", "ssl_cert_issued":
		default:
			continue
		}
		if strings.HasSuffix(tc.name, "back") {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			tc.start(h)
			h.scan(tc.check)
			tc.before(h)
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			check := namedCheck{tc.finding, func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
				found := tc.check(ctx, cfg, st)
				cancel()
				return found
			}}
			if got, _ := runParallelWithContext(parent, h.cfg, h.st, []namedCheck{check}, "test", false); len(got) != 0 {
				t.Fatal("abandoned scan returned findings")
			}
			if !reports(h.scan(tc.check), tc.finding) {
				t.Fatal("abandoned scan consumed the change")
			}
			if reports(h.scan(tc.check), tc.finding) {
				t.Fatal("successful retry did not record the change")
			}
		})
	}
}

func TestC2PartialSocketSnapshotKeepsObservationTime(t *testing.T) {
	st := newTestStore(t)
	at := time.Now().Add(-4 * time.Hour).UTC()
	c2MemorySeed(t, st, at)
	var recovered bool
	withMockOS(t, &mockOS{readFile: func(path string) ([]byte, error) {
		switch path {
		case "/proc/sys/kernel/random/boot_id":
			return []byte(testBootID), nil
		case "/proc/net/tcp":
			return []byte(procTCPHeader), nil
		case "/proc/net/tcp6":
			if !recovered {
				return nil, os.ErrPermission
			}
			return []byte(procTCPHeader + "1: " + hexAddr6(1, 40000) + " " + mappedAddr(203, 0, 113, 9, 443) + " 01 0 0 0 1001 0 12345\n"), nil
		}
		return nil, os.ErrNotExist
	}})
	CheckOutboundConnections(context.Background(), &config.Config{C2Blocklist: []string{"203.0.113.9"}}, st)
	recovered = true
	if got := c2MemoryScan(t, st).Observation.ObservedAt; !got.Equal(at) {
		t.Errorf("partial read refreshed an existing socket from %v to %v", at, got)
	}
}

func TestCpanelFailureWindow(t *testing.T) {
	for _, tc := range []struct {
		request, port string
		threshold     int
		check         CheckFunc
	}{
		{"GET /execute/Themes/list", "2083", apiFailThreshold, CheckAPIAuthFailures},
		{"POST /login/", "2096", webmailThreshold, CheckWebmailLogins},
	} {
		start := time.Date(2026, 11, 9, 8, 0, 0, 0, time.UTC)
		line := func(ident string, at time.Time) string {
			return "192.0.2.66 " + ident + " - [" + cpanelUTCStamp(at) + ` -0000] "` + tc.request + ` HTTP/1.1" 401 0 "-" "agent" "-" "-" ` + tc.port
		}
		t.Run(tc.port, func(t *testing.T) {
			var direct, proxy []string
			for i := range tc.threshold + 1 {
				direct = append(direct, line("-", start.Add(time.Duration(i)*time.Second)))
			}
			var latest time.Time
			for i := range tc.threshold {
				latest = start.Add(5*time.Hour + time.Duration(i)*time.Second)
				direct = append(direct, line("-", latest))
				proxy = append(proxy, line("proxy", start.Add(time.Duration(i)*time.Hour)))
			}
			cpanelScanLog(t, direct)
			if got := tc.check(context.Background(), &config.Config{}, nil); len(got) != 1 || !got[0].Observation.ObservedAt.Equal(latest) {
				t.Error("larger old burst hid the latest burst")
			}
			cpanelScanLog(t, proxy)
			if got := tc.check(context.Background(), &config.Config{}, nil); len(got) != 0 {
				t.Error("failures spread across the day counted as a burst on a service subdomain")
			}
		})
	}
}

func TestUPCPWindowRejectsMalformedTimes(t *testing.T) {
	for _, times := range [][2]string{{"25:00", "13:00"}, {"00:30", "24:00"}, {"bad", "14:00"}, {"01:30", "15:00x"}} {
		if inUPCPWindow(times[0], times[1], time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) {
			t.Errorf("invalid window %q lowered the severity", times)
		}
	}
}

func TestCancelledScanLeavesLogCursorsForRetry(t *testing.T) {
	for name, fn := range map[string]CheckFunc{"ssh_logins": CheckSSHLogins, "af_alg_socket_use": CheckAFAlgSocketUsage} {
		t.Run(name, func(t *testing.T) {
			st := newTestStore(t)
			if name == "ssh_logins" {
				appendLines(t, useAuthLog(t), sshAcceptedLine(time.Now().Add(-time.Minute), "198.51.100.20"))
			} else {
				withMockCmd(t, grepStubReturning([]byte(`type=SYSCALL msg=audit(1.0:1): a0=38 auid=1001 uid=1001 comm="x" exe="/x" key="csm_af_alg_socket"`)))
			}
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			check := namedCheck{name, func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
				found := fn(ctx, cfg, st)
				cancel()
				return found
			}}
			cfg := &config.Config{}
			if got, _ := runParallelWithContext(parent, cfg, st, []namedCheck{check}, "test", false); len(got) != 0 {
				t.Fatal("abandoned scan returned findings")
			}
			for _, want := range []int{1, 0} {
				got, _ := runParallel(cfg, st, []namedCheck{{name, fn}}, "test", false)
				if len(got) != want {
					t.Fatalf("got %d after cancellation, want %d", len(got), want)
				}
			}
		})
	}
}

func TestSeccompPartialChangesRestartOnlyChangedUnits(t *testing.T) {
	for _, op := range []string{"apply", "remove"} {
		t.Run(op, func(t *testing.T) {
			const first, second = "crond.service", "exim.service"
			sc := &systemctlMock{exists: map[string]bool{first: true, second: true}}
			withMockCmd(t, &mockCmd{run: sc.runHandler()})
			fs := newFakeFS()
			mock := fs.attachToMockOS()
			change := ApplyAFAlgSeccompDropIns
			if op == "remove" {
				change = RemoveAFAlgSeccompDropIns
				fs.exists[seccompDropInPath(first)] = true
				fs.exists[seccompDropInPath(second)] = true
				remove := mock.remove
				mock.remove = func(path string) error {
					if path == seccompDropInPath(second) {
						return os.ErrPermission
					}
					return remove(path)
				}
			} else {
				write := mock.writeFile
				mock.writeFile = func(path string, data []byte, mode os.FileMode) error {
					if path == seccompDropInPath(second) {
						return os.ErrPermission
					}
					return write(path, data, mode)
				}
			}
			withMockOS(t, mock)
			got, err := change()
			if err == nil || !strings.Contains(err.Error(), second) || !sliceEqual(got, []string{first}) || sc.daemonReloads != 1 || !sliceEqual(sc.reloadOrRestarts, got) {
				t.Errorf("changed %v, error %v, reloads %d, restarts %v", got, err, sc.daemonReloads, sc.reloadOrRestarts)
			}
		})
	}
}

func TestSSHDRejectsStrayEndMarkers(t *testing.T) {
	for _, config := range []string{"UseDNS no\n" + sshdBlockEnd, sshdBlockBegin + "\nUseDNS no\n" + sshdBlockEnd + "\n" + sshdBlockEnd} {
		if got, _, err := rewriteSSHDConfig(config, []keyValue{{"X11Forwarding", "no"}}, nil); err == nil || got != "" {
			t.Error("rewrote a block with an unmatched end marker")
		}
	}
}

func TestCancelledScanKeepsKernelModuleInterval(t *testing.T) {
	h := newTrackedHost(t)
	h.write("/proc/modules", "ext4 1 1 - Live\n")
	h.scan(CheckKernelModules)
	before, _ := h.st.GetRaw(kmodLastScanKey)
	h.write("/proc/modules", "ext4 1 1 - Live\nmod_a 1 1 - Live\n")
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	check := namedCheck{"kernel_modules", func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
		found := CheckKernelModules(ctx, cfg, st)
		cancel()
		return found
	}}
	runParallelWithContext(parent, h.cfg, h.st, []namedCheck{check}, "test", false)
	if after, _ := h.st.GetRaw(kmodLastScanKey); after != before {
		t.Error("cancelled scan moved the package activity cutoff")
	}
}

func TestOutboundConnectionsReadEphemeralRangeOnce(t *testing.T) {
	var reads int
	withMockOS(t, &mockOS{readFile: func(path string) ([]byte, error) {
		switch path {
		case "/proc/net/tcp":
			return []byte(procTCPHeader + strings.Repeat(c2Row, 10)), nil
		case "/proc/sys/net/ipv4/ip_local_port_range":
			reads++
			return []byte("40000 55000"), nil
		}
		return nil, os.ErrNotExist
	}})
	got := CheckOutboundConnections(context.Background(), &config.Config{BackdoorPorts: []int{50000}}, nil)
	if reads != 1 || len(got) != 0 {
		t.Errorf("%d port range reads, %d alerts, want one read and no alerts", reads, len(got))
	}
}

func TestSeccompQueryFailureIsNotAnAbsentUnit(t *testing.T) {
	fakeSystemctl(t, `"list-unit-files crond.service "*) echo "Cannot list unit files" >&2; exit 1 ;;`)
	fs := newFakeFS()
	withMockOS(t, fs.attachToMockOS())
	if units, err := ApplyAFAlgSeccompDropIns(); err == nil || !strings.Contains(err.Error(), "crond.service") || len(units) != 0 {
		t.Errorf("query error ignored, updated %v, error %v", units, err)
	}
	if r := auditAlgifAEADState(AFAlgKernelState{BuiltIn: true}); !strings.Contains(r.Message, "crond.service") || strings.Contains(r.Message, "in time") {
		t.Errorf("wrong query failure message %q", r.Message)
	}
	if got := SummarizeAFAlgSeccompCoverage(); !sliceEqual(got.Unknown, []string{"crond.service"}) {
		t.Errorf("unknown units %v", got.Unknown)
	}
}

func TestWPCronRefusesAmbiguousMissingCrontab(t *testing.T) {
	for name, list := range map[string]string{
		"partial":     "echo '0 3 * * * /home/alice/backup.sh'; echo 'no crontab for alice' >&2",
		"wrong owner": "echo 'no crontab for bob' >&2",
		"other error": "echo 'cannot verify no crontab for alice' >&2",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(dir+"/crontab", []byte("#!/bin/sh\n"+list+"\nexit 1\n"), 0755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			if _, err := readUserCrontab("alice"); err == nil {
				t.Error("failed listing treated as a missing crontab")
			}
		})
	}
}

func TestDomlogUnverifiedLoopback(t *testing.T) {
	for _, tc := range []struct {
		name, peer, xff string
		rewrite         RewriteState
	}{
		{"forwarded", "192.0.2.10", "::ffff:127.0.0.2", RewriteNone},
		{"replaced", "127.0.0.2", "", RewriteActive},
		{"unknown", "::1", "", RewriteUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withHTTPRewrite(t, HTTPRewrite{State: tc.rewrite})
			cfg := &config.Config{}
			cfg.WebServer.TrustedProxies = []string{"192.0.2.10"}
			cfg.Thresholds.HTTPFloodThreshold = wpLoginThreshold
			s := newDomlogStats()
			for range wpLoginThreshold {
				s.scan(accessLogRecord{RemoteIP: tc.peer, XFF: tc.xff, Method: "POST", URI: "/wp-login.php", Time: s.scanTime}, cfg, nopBotClassifier{})
			}
			got := s.emit(cfg)
			if len(got) != 1 || !reports(got, "wp_login_bruteforce") {
				t.Fatalf("want the login alert alone, got %+v", got)
			}
			keys := make(map[string]string)
			for _, f := range got {
				if f.SourceIP != "" || f.ProxiedClient || f.Attribution.Valid() || f.Observation != (alert.Observation{}) {
					t.Error("loopback became an enforcement target")
				}
				if strings.Contains(f.DedupKey, "127.0.0.2") || strings.Contains(f.DedupKey, "::1") {
					t.Error("finding retains the logged address in its deduplication key")
				}
				keys[f.Check] = f.Key()
			}
			s.scan(accessLogRecord{RemoteIP: tc.peer, XFF: tc.xff, Method: "POST", URI: "/wp-login.php", Time: s.scanTime}, cfg, nopBotClassifier{})
			again := s.emit(cfg)
			if len(again) != len(got) {
				t.Fatal("missing ongoing alert")
			}
			for _, f := range again {
				if keys[f.Check] != f.Key() {
					t.Errorf("%s re-alerts as the count grows", f.Check)
				}
			}
		})
	}
}

// A cache crawler or a cron job calls its own site often. Volume alone from
// an address nobody can verify is no attack.
func TestDomlogOwnCrawlerRaisesNoAlert(t *testing.T) {
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive})
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 100
	cfg.Thresholds.HTTPUAScriptingEnabled = true
	s := newDomlogStats()
	for i := range 500 {
		s.scan(accessLogRecord{RemoteIP: "127.0.0.1", Method: "GET", URI: fmt.Sprintf("/page-%d/", i), UserAgent: "curl/8.5.0", Time: s.scanTime}, cfg, nopBotClassifier{})
	}
	if got := s.emit(cfg); len(got) != 0 {
		t.Errorf("the server's own crawler was reported: %+v", got)
	}
}

// Probing for missing pages and attack tools are nothing a site does to
// itself, so a loopback address does not hide them.
func TestDomlogUnverifiedLoopbackScannerIsReported(t *testing.T) {
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive})
	cfg := scannerCfg(30, 90, 10, nil)
	probes := newDomlogStatsAt(scannerTestNow)
	tool := newDomlogStatsAt(scannerTestNow)
	for i := range 40 {
		probes.scan(accessLogRecord{RemoteIP: "127.0.0.1", Method: "GET", URI: fmt.Sprintf("/missing-%d.php", i), Status: 404, UserAgent: "Mozilla/5.0", Time: scannerTestNow}, cfg, nopBotClassifier{})
	}
	tool.scan(accessLogRecord{RemoteIP: "127.0.0.1", Method: "GET", URI: "/", UserAgent: "sqlmap/1.8", Time: scannerTestNow}, cfg, nopBotClassifier{})
	for check, s := range map[string]*domlogStats{"http_scanner_profile": probes, "http_ua_spoof": tool} {
		got := s.emit(cfg)
		if len(got) != 1 || got[0].Check != check || got[0].SourceIP != "" || got[0].Attribution.Valid() {
			t.Errorf("%s: want one alert without an address, got %+v", check, got)
		}
	}
}

func TestAbandonedScannerLeavesGapForRetry(t *testing.T) {
	resetScannerScans(t)
	cfg := scannerCfg(30, 90, 10, nil)
	prev := scannerTestNow.Add(-10 * time.Minute)
	scannerScans.last.at = prev
	scan := func(ctx context.Context) int {
		s := newDomlogStatsAt(scannerTestNow)
		s.beginScan(ctx, cfg)
		scanProbes(s, cfg, nopBotClassifier{}, 40, 7*time.Minute, "Mozilla/5.0")
		return len(findScannerFindings(s.finishScan(ctx, cfg)))
	}
	ctx, claims := withCheckClaims(context.Background())
	if scan(ctx) != 1 {
		t.Fatal("missing initial finding")
	}
	claims.settle(false)
	if !scannerScans.last.at.Equal(prev) || scan(context.Background()) != 1 || scan(context.Background()) != 0 {
		t.Fatal("abandoned scan consumed the scanner burst or retry did not record it")
	}
}

func TestOlderScanDoesNotReplaceNewerSSHReference(t *testing.T) {
	h := newTrackedHost(t)
	h.write(rootAuthorizedKeys, "# initial")
	h.scan(CheckSSHKeys)
	ctx, claims := withCheckClaims(context.Background())
	h.write(rootAuthorizedKeys, "# changed")
	if !reports(CheckSSHKeys(ctx, h.cfg, h.st), "ssh_keys") {
		t.Fatal("missing change")
	}
	h.write(rootAuthorizedKeys, "# latest")
	if !reports(h.scan(CheckSSHKeys), "ssh_keys") {
		t.Fatal("missing newer change")
	}
	claims.settle(true)
	if reports(h.scan(CheckSSHKeys), "ssh_keys") {
		t.Fatal("older scan replaced newer reference")
	}
}

func TestC2SlowIPv6ReadCannotBlockOrUndoAnotherSnapshot(t *testing.T) {
	st := newTestStore(t)
	started, release := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	withMockOS(t, &mockOS{readFile: func(path string) ([]byte, error) {
		switch path {
		case "/proc/sys/kernel/random/boot_id":
			return []byte(testBootID), nil
		case "/proc/net/tcp":
			if reads.Add(1) == 1 {
				return []byte(procTCPHeader), nil
			}
			return []byte(procTCPHeader + c2Row), nil
		case "/proc/net/tcp6":
			if reads.Load() == 1 {
				close(started)
				<-release
			}
			return []byte(procTCPHeader), nil
		}
		return nil, os.ErrNotExist
	}})
	cfg := &config.Config{C2Blocklist: []string{"203.0.113.9"}}
	oldDone := make(chan struct{})
	go func() {
		defer close(oldDone)
		CheckOutboundConnections(context.Background(), cfg, st)
	}()
	<-started
	next := make(chan []alert.Finding, 1)
	go func() { next <- CheckOutboundConnections(context.Background(), cfg, st) }()
	select {
	case got := <-next:
		close(release)
		<-oldDone
		if len(got) != 1 || got[0].Observation != c2MemoryScan(t, st).Observation {
			t.Fatal("late empty snapshot erased the newer observation")
		}
	case <-time.After(2 * time.Second):
		close(release)
		<-oldDone
		<-next
		t.Fatal("blocked a second scan during an IPv6 read")
	}
}

func TestC2RetiredSocketCannotGainFreshEvidence(t *testing.T) {
	st := newTestStore(t)
	at := time.Now().Add(-4 * time.Hour).UTC()
	c2MemorySeed(t, st, at)
	withMockOS(t, &mockOS{readFile: func(path string) ([]byte, error) {
		switch path {
		case "/proc/sys/kernel/random/boot_id":
			return []byte(testBootID), nil
		case "/proc/net/tcp":
			return []byte(procTCPHeader + c2Row), nil
		case "/proc/net/tcp6":
			// A newer empty snapshot retires this socket before the
			// earlier scan has finished reading both families.
			st.DeleteRaw(c2SocketsSeenKey)
			return []byte(procTCPHeader), nil
		}
		return nil, os.ErrNotExist
	}})
	if got := c2MemoryScan(t, st).Observation.ObservedAt; !got.Equal(at) {
		t.Errorf("retired socket gained a new timestamp %v, want %v", got, at)
	}
	if _, ok := st.GetRaw(c2SocketsSeenKey); ok {
		t.Fatal("restored a retired socket")
	}
}

func TestCrontabShellFallbackIsNotAPipeline(t *testing.T) {
	for _, cmd := range []string{
		"curl -fsS https://example.com/status || sh </home/alice/notify",
		"wget -q https://example.com/feed || /bin/sh -s < /home/alice/notify",
		"base64 -d file.b64 || sh < /home/alice/recover",
	} {
		if got := MatchCrontabPatternsDeep("0 2 * * * "+cmd, nil); len(got) != 0 {
			t.Errorf("shell fallback marked as pipe: %v", got)
		}
	}
}
