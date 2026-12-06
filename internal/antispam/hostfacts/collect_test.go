package hostfacts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/antispam/dovecot"
	"github.com/pidginhost/csm/internal/ipmap"
	"github.com/pidginhost/csm/internal/platform"
)

type fakeRun struct {
	results map[string]antispam.CommandResult
	calls   []string
}

func (f *fakeRun) run(_ context.Context, name string, args ...string) antispam.CommandResult {
	line := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, line)
	if r, ok := f.results[line]; ok {
		return r
	}
	return antispam.CommandResult{Err: errors.New("command failed")}
}

func lookup(ids map[string]int) func(string) (int, error) {
	return func(name string) (int, error) {
		if id, ok := ids[name]; ok {
			return id, nil
		}
		return -1, fmt.Errorf("unknown %s", name)
	}
}

func testCollector(d string, run *fakeRun) collector {
	return collector{
		layout: Layout{
			GeneratedConf:  filepath.Join(d, "exim.conf"),
			IncludeRoot:    d,
			LocalConf:      filepath.Join(d, "exim.conf.local"),
			SpamdDisabled:  filepath.Join(d, "spamddisable"),
			GlobalEnable:   filepath.Join(d, "global_spamassassin_enable"),
			Record:         filepath.Join(d, "installed.json"),
			ResolvConf:     filepath.Join(d, "resolv.conf"),
			RspamdLocalDir: filepath.Join(d, "local.d"),
		},
		stack:          func() antispam.MailStack { return antispam.StackExim },
		run:            run.run,
		lookPath:       func(string) (string, error) { return "/usr/bin/systemd-run", nil },
		uid:            lookup(map[string]int{"_rspamd": 979, "mailnull": 47}),
		gid:            lookup(map[string]int{"mail": 12}),
		userName:       func(string) (string, error) { return "", errors.New("unknown uid") },
		primaryGID:     lookup(map[string]int{"_rspamd": 974}),
		interfaceAddrs: func() ([]net.Addr, error) { return nil, nil },
		readGroup:      func() ([]byte, error) { return nil, nil },
		readPasswd:     func() ([]byte, error) { return nil, nil },
		dovecot:        func(context.Context) (dovecot.Snapshot, error) { return dovecot.Snapshot{Complete: true}, nil },
	}
}

// Only an include CSM can follow is read; a missing file reads as empty and
// an unreadable one is left out, so its include stays unverifiable.
func TestCollectReadsFollowableIncludes(t *testing.T) {
	d := t.TempDir()
	mkdir(t, filepath.Join(d, "etc"))
	write(t, filepath.Join(d, "etc", "srs"), "SRS_SECRET = x\n")
	write(t, filepath.Join(d, "etc", "plain"), "SRS_SECRET = x\n")
	mkdir(t, filepath.Join(d, "etc", "dir"))
	write(t, filepath.Join(d, "exim.conf"), ".include_if_exists /etc/srs\n.include_if_exists /etc/missing\n"+
		".include_if_exists /etc/dir\n.include /etc/plain\n")
	c := testCollector(d, &fakeRun{})
	if f := c.installed(); len(f.EximIncludes) != 0 {
		t.Error("disabled antispam read include contents")
	}
	f := c.collect(context.Background(), filepath.Join(d, "sock"))
	want := map[string]string{"/etc/srs": "SRS_SECRET = x\n", "/etc/missing": ""}
	if !maps.EqualFunc(f.EximIncludes, want, func(got antispam.Secret, want string) bool { return got.Reveal() == want }) {
		t.Fatal("unexpected set of included files or contents")
	}
}

func TestCollectReadsEveryFact(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "exim.conf"), "generated\n")
	write(t, filepath.Join(d, "exim.conf.local"), "@CONFIG@\n")
	write(t, filepath.Join(d, "spamddisable"), "")
	write(t, filepath.Join(d, "filter"), "if $spam_score_int is above 50 then\n  seen finish\nendif\n")
	mkdir(t, filepath.Join(d, "local.d"))
	write(t, filepath.Join(d, "local.d", "actions.conf"), antispam.ManagedHeader+"\n")
	write(t, filepath.Join(d, "local.d", "policies_group.conf"), "symbols {}\n")
	mkdir(t, filepath.Join(d, "local.d", "url_group.conf"))
	mkdir(t, filepath.Join(d, "rspamd"))
	sock := serve(t, filepath.Join(d, "rspamd"), pong)

	conf := filepath.Join(d, "exim.conf")
	results := map[string]antispam.CommandResult{
		"exim -bV": {Stdout: "Exim version 4.100.1 #2\n"},
		"exim -bP prdr_enable chunking_advertise_hosts": {Stdout: "no_prdr_enable\n"},
		"exim -bP message_size_limit log_file_path exim_user exim_group system_filter acl_smtp_rcpt acl_smtp_data": {
			Stdout: "message_size_limit = 50M\nlog_file_path = /var/log/exim_%slog\nexim_user = mailnull\nexim_group = mail\nsystem_filter = " + filepath.Join(d, "filter") + "\n",
		},
		"rspamd --version":               {Stdout: "Rspamd daemon version 4.2.1\n"},
		"rspamadm --version":             {Stdout: "Rspamadm 4.2.1\n"},
		"rspamadm configdump -j options": {Stdout: `{"max_message": 62914560}`},
		"systemctl show -p LoadState -p User -p Group -p CanReload rspamd.service": {Stdout: "User=_rspamd\nLoadState=loaded\nCanReload=yes\n"},
		"systemctl show -p LoadState -p User -p Group -p CanReload exim.service":   {Stdout: "User=\nLoadState=loaded\nCanReload=yes\n"},
	}
	for i, probe := range antispam.NamedListProbes() {
		results["exim -C "+conf+" -be "+probe] = antispam.CommandResult{Stdout: fmt.Sprintf("probe %d\n", i)}
	}
	run := &fakeRun{results: results}
	c := testCollector(d, run)
	c.layout.Targets = []antispam.Target{
		{Path: filepath.Join(d, "local.d", "actions.conf"), Kind: antispam.TargetRspamd},
		{Path: filepath.Join(d, "local.d", "rbl.conf"), Kind: antispam.TargetRspamd},
	}

	f := c.collect(context.Background(), sock)

	if f.Stack != antispam.StackExim || f.MonitoredLog != platform.EximMainLog {
		t.Errorf("platform facts %q %q", f.Stack, f.MonitoredLog)
	}
	if f.EximVersion.Stdout != "Exim version 4.100.1 #2\n" || f.EximOptions.Stdout != "no_prdr_enable\n" ||
		!strings.Contains(f.EximSettings.Stdout, "message_size_limit = 50M") || f.RspamdOptions.Stdout != `{"max_message": 62914560}` ||
		f.RspamdVersion.Stdout == "" || f.RspamadmVersion.Stdout == "" || f.RspamdService.Err != nil || f.EximService.Err != nil {
		t.Errorf("command results %+v", f)
	}
	for i, r := range f.NamedLists {
		if r.Stdout != fmt.Sprintf("probe %d\n", i) {
			t.Errorf("named list %d = %+v; want it run against %s", i, r, conf)
		}
	}
	if len(f.NamedLists) != len(antispam.NamedListProbes()) {
		t.Errorf("%d named-list results", len(f.NamedLists))
	}
	if f.GeneratedConf != "generated\n" || f.GeneratedErr != nil || f.LocalConf != "@CONFIG@\n" || f.LocalErr != nil {
		t.Errorf("config files %q %v %q %v", f.GeneratedConf, f.GeneratedErr, f.LocalConf, f.LocalErr)
	}
	if !f.SpamdDisabled || f.SpamdDisabledErr != nil || f.GlobalEnable || f.GlobalEnableErr != nil {
		t.Errorf("spamd %t %v global %t %v", f.SpamdDisabled, f.SpamdDisabledErr, f.GlobalEnable, f.GlobalEnableErr)
	}
	// The operator's group files for the symbols CSM weighs: present, absent
	// and unreadable.
	if g := f.GroupFiles["policies"]; g.Content != "symbols {}\n" || g.Err != nil {
		t.Errorf("policies group file %+v", g)
	}
	if g, ok := f.GroupFiles["html"]; !ok || g.Content != "" || g.Err != nil {
		t.Errorf("absent html group file %+v, %t", g, ok)
	}
	if g := f.GroupFiles["url"]; g.Err == nil {
		t.Errorf("url group file is a directory, read %+v", g)
	}
	if !strings.HasPrefix(f.SystemFilter, "if $spam_score_int") || f.SystemFilterErr != nil || f.SystemdRunErr != nil {
		t.Errorf("filter %q %v systemd-run %v", f.SystemFilter, f.SystemFilterErr, f.SystemdRunErr)
	}
	// The test files are not root-owned, so the collector stats them but
	// never reads their content.
	if len(f.Targets) != 2 || !f.Targets[0].File.Mode.IsRegular() || f.Targets[0].Content != "" || !f.Targets[1].Missing {
		t.Errorf("targets %+v", f.Targets)
	}
	s := f.Socket
	if s.Err != nil || s.Missing || s.PingErr != nil || s.PeerUID != wantPeer() || s.RspamdUID != 979 || s.EximUID != 47 || s.EximGID != 12 {
		t.Errorf("socket %+v", s)
	}
	want := []string{
		"exim -bV",
		"exim -bP prdr_enable chunking_advertise_hosts",
		"exim -bP message_size_limit log_file_path exim_user exim_group system_filter acl_smtp_rcpt acl_smtp_data",
	}
	for _, probe := range antispam.NamedListProbes() {
		want = append(want, "exim -C "+conf+" -be "+probe)
	}
	want = append(want, "rspamd --version", "rspamadm --version", "rspamadm configdump -j options",
		"rspamadm configdump -j actions", "rspamadm configdump -m", "rspamadm configdump -j phishing",
		"rspamadm configdump -j rbl", "rspamadm configdump -j",
		"systemctl show -p LoadState -p User -p Group -p CanReload rspamd.service",
		"systemctl show -p LoadState -p User -p Group -p CanReload exim.service")
	if !slices.Equal(run.calls, want) {
		t.Errorf("commands\n got %q\nwant %q", run.calls, want)
	}
}

func TestCollectPostfixFacts(t *testing.T) {
	const (
		postconf = "postconf -x -h smtpd_milters milter_default_action message_size_limit queue_directory mail_version milter_mail_macros"
		master   = "postconf -F smtp/inet/command smtp/inet/chroot smtpd/pass/chroot"
		instance = "systemctl show -p LoadState -p ActiveState postfix@-.service"
		wrapper  = "systemctl show -p LoadState -p ActiveState postfix.service"
		workers  = "rspamadm configdump -j worker"
		rspamd   = "systemctl show -p LoadState -p User -p Group -p CanReload rspamd.service"
	)
	down := antispam.CommandResult{Stdout: "LoadState=loaded\nActiveState=failed\n"}
	up := antispam.CommandResult{Stdout: "LoadState=loaded\nActiveState=active\n"}
	for _, tc := range []struct {
		name     string
		instance antispam.CommandResult
		want     antispam.CommandResult
		queried  []string
	}{
		// Debian and Ubuntu run postfix in postfix@-.service; postfix.service
		// is a oneshot wrapper that stays active while postfix is down.
		{"instance unit", down, down, []string{instance}},
		{"single unit", antispam.CommandResult{Stdout: "LoadState=not-found\nActiveState=inactive\n"}, up, []string{instance, wrapper}},
		{"instance query failed", antispam.CommandResult{Err: errors.New("exit status 1")}, antispam.CommandResult{Err: errors.New("exit status 1")}, []string{instance}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			// Exim's files exist, so reading them on Postfix would show.
			write(t, filepath.Join(d, "exim.conf"), "generated\n")
			write(t, filepath.Join(d, "spamddisable"), "")
			mkdir(t, filepath.Join(d, "rspamd"))
			sock := serve(t, filepath.Join(d, "rspamd"), pong)
			run := &fakeRun{results: map[string]antispam.CommandResult{
				rspamd:   {Stdout: "User=_rspamd\nLoadState=loaded\nCanReload=yes\n"},
				postconf: {Stdout: "inet:127.0.0.1:11332\naccept\n52428800\n/var/spool/postfix\n3.7.11\ni {auth_type} {auth_authen} {auth_author} {mail_addr} {mail_host} {mail_mailer}\n"},
				master:   {Stdout: "smtp/inet/command = smtpd\nsmtp/inet/chroot = y\n"},
				instance: tc.instance,
				wrapper:  up,
				workers:  {Stdout: `{"rspamd_proxy": {"bind_socket": "localhost:11332", "milter": true}}`},
			}}
			c := testCollector(d, run)
			c.stack = func() antispam.MailStack { return antispam.StackPostfix }

			f := c.collect(context.Background(), sock)

			if f.Stack != antispam.StackPostfix || f.Postconf != run.results[postconf] || f.PostfixMaster != run.results[master] ||
				f.RspamdWorkers != run.results[workers] {
				t.Errorf("Postfix facts %q %+v %+v %+v", f.Stack, f.Postconf, f.PostfixMaster, f.RspamdWorkers)
			}
			if f.PostfixService.Stdout != tc.want.Stdout || (f.PostfixService.Err == nil) != (tc.want.Err == nil) {
				t.Errorf("postfix service %+v, want %+v", f.PostfixService, tc.want)
			}
			if f.MonitoredLog != "" || f.GeneratedConf != "" || f.GeneratedErr != nil || f.SpamdDisabled || f.SystemFilterErr != nil ||
				f.Socket.EximUID != -1 || f.Socket.EximGID != -1 {
				t.Errorf("Exim facts collected on Postfix: log %q, config %q %v, spamd %t, filter %v, exim ids %d %d",
					f.MonitoredLog, f.GeneratedConf, f.GeneratedErr, f.SpamdDisabled, f.SystemFilterErr, f.Socket.EximUID, f.Socket.EximGID)
			}
			if f.Socket.Missing || f.Socket.PingErr != nil || f.Socket.RspamdUID != 979 {
				t.Errorf("socket %+v", f.Socket)
			}
			want := []string{"rspamd --version", "rspamadm --version", "rspamadm configdump -j options",
				"rspamadm configdump -j actions", "rspamadm configdump -m", "rspamadm configdump -j phishing",
				"rspamadm configdump -j rbl", "rspamadm configdump -j", rspamd, postconf, master}
			want = append(append(want, tc.queried...), workers)
			if !slices.Equal(run.calls, want) {
				t.Errorf("commands\n got %q\nwant %q", run.calls, want)
			}
		})
	}
}

// On Postfix too, failed probes are temporary: a broken probe must never
// remove an installed integration.
func TestCollectPostfixFailedProbesStayTemporary(t *testing.T) {
	c := testCollector(t.TempDir(), &fakeRun{})
	c.stack = func() antispam.MailStack { return antispam.StackPostfix }
	c.lookPath = func(string) (string, error) { return "", errors.New("not found") }

	problems := antispam.CheckHost(c.collect(context.Background(), "/csm-antispam-test-missing/s"))

	if len(problems) == 0 {
		t.Fatal("no problems on a host where every probe failed")
	}
	for _, p := range problems {
		if p.Severity != antispam.Temporary {
			t.Errorf("%s is %d (%s), want temporary", p.Code, p.Severity, p.Detail)
		}
	}
}

func TestStackFor(t *testing.T) {
	for _, tc := range []struct {
		cpanel bool
		mta    platform.MTAKind
		want   antispam.MailStack
	}{
		{true, platform.MTAExim, antispam.StackExim},
		{true, platform.MTAPostfix, antispam.StackNone},
		{true, platform.MTAUnknown, antispam.StackNone},
		{false, platform.MTAPostfix, antispam.StackPostfix},
		{false, platform.MTAExim, antispam.StackNone},
		{false, platform.MTAUnknown, antispam.StackNone},
	} {
		if got := stackFor(tc.cpanel, tc.mta); got != tc.want {
			t.Errorf("stackFor(%t, %q) = %q, want %q", tc.cpanel, tc.mta, got, tc.want)
		}
	}
}

// When every probe fails, nothing reads as root and CheckHost reports only
// temporary problems: a broken probe must never remove an installed
// integration.
func TestCollectFailedProbesStayTemporary(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "spamddisable"), "")
	c := testCollector(d, &fakeRun{})
	c.lookPath = func(string) (string, error) { return "", errors.New("not found") }

	f := c.collect(context.Background(), "/csm-antispam-test-missing/s")

	s := f.Socket
	if s.RspamdUID != -1 || s.EximUID != -1 || s.EximGID != -1 || s.PeerUID != -1 || !s.Missing {
		t.Errorf("socket %+v", s)
	}
	if f.RspamdGID != -1 || f.ResolvConf != "" || !errors.Is(f.ResolvConfErr, fs.ErrNotExist) {
		t.Errorf("feed identity or resolver failure was lost: gid %d, resolver error %v", f.RspamdGID, f.ResolvConfErr)
	}
	if f.SystemFilter != "" || f.SystemFilterErr != nil || f.GeneratedErr == nil || f.LocalErr != nil || f.SystemdRunErr == nil {
		t.Errorf("facts %+v", f)
	}
	problems := antispam.CheckHost(f)
	if len(problems) == 0 {
		t.Fatal("no problems on a host where every probe failed")
	}
	for _, p := range problems {
		if p.Severity != antispam.Temporary {
			t.Errorf("%s is %d (%s), want temporary", p.Code, p.Severity, p.Detail)
		}
	}
}

func TestServiceUser(t *testing.T) {
	c := testCollector(t.TempDir(), &fakeRun{})
	for _, tc := range []struct {
		show antispam.CommandResult
		want int
	}{
		{antispam.CommandResult{Stdout: "User=_rspamd\nLoadState=loaded\n"}, 979},
		{antispam.CommandResult{Stdout: "User=\nLoadState=loaded\n"}, -1},
		{antispam.CommandResult{Stdout: "User=1500\nLoadState=loaded\n"}, 1500},
		{antispam.CommandResult{Stdout: "User=nosuch\nLoadState=loaded\n"}, -1},
		{antispam.CommandResult{Stdout: "LoadState=loaded\n"}, -1},
		{antispam.CommandResult{Stdout: "User=\nLoadState=not-found\n"}, -1},
		{antispam.CommandResult{Stdout: "User=_rspamd\nLoadState=loaded\n", Err: errors.New("boom")}, -1},
	} {
		if got := c.serviceUser(tc.show); got != tc.want {
			t.Errorf("serviceUser(%q, %v) = %d, want %d", tc.show.Stdout, tc.show.Err, got, tc.want)
		}
	}
}

func TestRootServiceUserDoesNotProveWorkerIdentity(t *testing.T) {
	c := testCollector(t.TempDir(), &fakeRun{})
	for _, value := range []string{"", "root", "0"} {
		t.Run("User="+value, func(t *testing.T) {
			c.uid = lookup(map[string]int{"root": 0})
			uid := c.serviceUser(antispam.CommandResult{Stdout: "LoadState=loaded\nUser=" + value + "\n"})
			if uid != -1 {
				t.Errorf("worker uid = %d; a root-started rspamd can drop privileges with -u", uid)
			}
			f := antispam.HostFacts{Stack: antispam.StackExim, Socket: antispam.SocketFacts{
				Socket: antispam.PathFacts{Path: antispam.DefaultSocket, UID: 979, Mode: fs.ModeSocket | 0o666},
				Parents: []antispam.PathFacts{
					{Path: "/", Mode: fs.ModeDir | 0o755},
					{Path: "/run", Mode: fs.ModeDir | 0o755},
					{Path: "/run/rspamd", UID: 979, Mode: fs.ModeDir | 0o755},
				},
				RspamdUID: uid, PeerUID: 979, EximUID: 47, EximGID: 12,
			}}
			var socketProblems []antispam.Problem
			for _, p := range antispam.CheckHost(f) {
				if p.Code == antispam.CodeSocket {
					socketProblems = append(socketProblems, p)
				}
			}
			if len(socketProblems) != 1 || socketProblems[0].Severity != antispam.Temporary {
				t.Fatalf("socket problems = %+v; want one temporary identity failure", socketProblems)
			}
		})
	}
}

func TestCollectSystemFilterStates(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	write(t, filepath.Join(d, "exim.conf"), "")
	filter := filepath.Join(d, "filter")
	content := "if $spam_score_int is above 50 then\n  seen finish\nendif\n"
	write(t, filter, content)
	write(t, filepath.Join(d, "relative-filter"), "")
	expanded := filepath.Join(d, "filter.$sender_address")
	write(t, expanded, "")
	for _, tc := range []struct {
		name     string
		result   antispam.CommandResult
		wantText string
		wantErr  bool
		wantSev  antispam.Severity
		wantN    int
	}{
		{name: "missing option", result: antispam.CommandResult{Stdout: "message_size_limit = 50M\n"}, wantErr: true, wantSev: antispam.Temporary, wantN: 1},
		{name: "disabled", result: antispam.CommandResult{Stdout: "system_filter =\n"}},
		{name: "relative path", result: antispam.CommandResult{Stdout: "system_filter = relative-filter\n"}, wantErr: true, wantSev: antispam.Temporary, wantN: 1},
		{name: "expanded path", result: antispam.CommandResult{Stdout: "system_filter = " + expanded + "\n"}, wantErr: true, wantSev: antispam.Temporary, wantN: 1},
		{name: "unreadable", result: antispam.CommandResult{Stdout: "system_filter = " + filepath.Join(d, "missing") + "\n"}, wantErr: true, wantSev: antispam.Temporary, wantN: 1},
		{name: "spam rules", result: antispam.CommandResult{Stdout: "system_filter = " + filter + "\n"}, wantText: content, wantSev: antispam.Definite, wantN: 1},
		{name: "failed probe with partial output", result: antispam.CommandResult{Stdout: "system_filter = " + filter + "\n", Err: errors.New("failed")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCollector(d, &fakeRun{results: map[string]antispam.CommandResult{
				"exim -bP message_size_limit log_file_path exim_user exim_group system_filter acl_smtp_rcpt acl_smtp_data": tc.result,
			}})
			f := c.collect(context.Background(), "/csm-antispam-test-missing/s")
			if f.SystemFilter != tc.wantText || (f.SystemFilterErr != nil) != tc.wantErr {
				t.Errorf("system filter = %q, %v; want %q, error %t", f.SystemFilter, f.SystemFilterErr, tc.wantText, tc.wantErr)
			}
			var filterProblems []antispam.Problem
			for _, p := range antispam.CheckHost(f) {
				if p.Code == antispam.CodeSpamScoreRules {
					filterProblems = append(filterProblems, p)
				}
			}
			if len(filterProblems) != tc.wantN || tc.wantN == 1 && filterProblems[0].Severity != tc.wantSev {
				t.Errorf("filter problems = %+v; want %d with severity %d", filterProblems, tc.wantN, tc.wantSev)
			}
		})
	}
}

func TestCollectGlobalEnableStatFailureIsReported(t *testing.T) {
	d := t.TempDir()
	c := testCollector(d, &fakeRun{})
	if err := os.Symlink(filepath.Base(c.layout.GlobalEnable), c.layout.GlobalEnable); err != nil {
		t.Fatal(err)
	}
	f := c.collect(context.Background(), "/csm-antispam-test-missing/s")
	if f.GlobalEnable || f.GlobalEnableErr == nil {
		t.Errorf("global flag = %t, %v; want a retained stat error", f.GlobalEnable, f.GlobalEnableErr)
	}
	var problems []antispam.Problem
	for _, p := range antispam.CheckHost(f) {
		if p.Code == antispam.CodeGlobalEnable {
			problems = append(problems, p)
		}
	}
	if len(problems) != 1 || problems[0].Severity != antispam.Warning {
		t.Fatalf("global opt-out problems = %+v; want one warning for an unverifiable flag", problems)
	}
}

func TestRunCommandCapturesStreams(t *testing.T) {
	r := runCommand(context.Background(), "sh", "-c", "echo out; echo err >&2; exit 3")
	if r.Stdout != "out\n" || r.Stderr != "err\n" || r.Err == nil {
		t.Fatalf("got %+v", r)
	}
	if r := runCommand(context.Background(), "true"); r.Err != nil {
		t.Fatalf("true: %v", r.Err)
	}
}

func TestRunCommandStopsAtDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := runCommand(ctx, "sleep", "5")
	if !errors.Is(r.Err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", r.Err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("took %s", elapsed)
	}
}

// The local Exim configuration is read both as a host fact and as a mutation
// target. Either read must reject oversized files without returning a prefix.
func TestConfigurationReadsRejectOversizedFiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		read func(string) (string, error)
	}{
		{"host fact", readText},
		{"mutation target", func(p string) (string, error) { return readRegularContent(p, maxConfigBytes) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "exim.conf.local")
			write(t, p, "")
			if err := os.Truncate(p, maxConfigBytes); err != nil {
				t.Fatal(err)
			}
			if got, err := tc.read(p); err != nil || len(got) != maxConfigBytes {
				t.Fatalf("file at the limit: %d bytes, err %v", len(got), err)
			}
			if err := os.Truncate(p, maxConfigBytes+1); err != nil {
				t.Fatal(err)
			}
			if got, err := tc.read(p); err == nil || got != "" {
				t.Fatalf("oversized file: %d bytes, err %v; want an error", len(got), err)
			}
		})
	}
}

func TestReadConfigContentStopsAtLimit(t *testing.T) {
	for _, limit := range []int64{antispam.MaxRecordBytes, maxConfigBytes} {
		r := strings.NewReader(strings.Repeat("x", int(limit)+2))
		if got, err := readConfigContent(r, limit); err == nil || got != "" {
			t.Fatalf("oversized content: %d bytes, err %v; want an error with no content", len(got), err)
		}
		if r.Len() != 1 {
			t.Fatalf("unread bytes = %d; want 1 so only the limit plus one byte was read", r.Len())
		}
	}
}

func TestReadConfigContentDiscardsPartialRead(t *testing.T) {
	wantErr := errors.New("read failure")
	r := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(wantErr))
	if got, err := readConfigContent(r, maxConfigBytes); got != "" || !errors.Is(err, wantErr) {
		t.Fatalf("failed read: got %q, err %v; want no content and the read error", got, err)
	}
}

func TestRunCommandUsesItsLimit(t *testing.T) {
	start := time.Now()
	r := RunCommand(context.Background(), 100*time.Millisecond, "sleep", "5")
	if !errors.Is(r.Err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Errorf("sleep ran %v with error %v", time.Since(start), r.Err)
	}
}

func TestRunCommandDeadlineStopsChildren(t *testing.T) {
	p := filepath.Join(t.TempDir(), "late-write")
	r := RunCommand(context.Background(), 250*time.Millisecond, "sh", "-c", `(printf ready; sleep 0.5; printf survived > "$1") & wait`, "sh", p)
	if !errors.Is(r.Err, context.DeadlineExceeded) || r.Stdout != "ready" {
		t.Fatalf("command = %+v; want deadline exceeded", r)
	}
	time.Sleep(600 * time.Millisecond)
	if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("child kept running after the deadline: %v", err)
	}
}

func TestRunCommandStopsChildrenHoldingOutput(t *testing.T) {
	for _, exit := range []string{"0", "1"} {
		t.Run(exit, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "late-write")
			r := RunCommand(context.Background(), 5*time.Second, "sh", "-c", `(printf ready; sleep 1.5; printf survived > "$1") & exit "$2"`, "sh", p, exit)
			if r.Stdout != "ready" || r.Err == nil || exit == "0" && !errors.Is(r.Err, exec.ErrWaitDelay) {
				t.Fatalf("command = %+v; want a pipe-drain failure", r)
			}
			time.Sleep(700 * time.Millisecond)
			if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("child kept running after its parent exited: %v", err)
			}
		})
	}
}

func TestRunCommandDeadlineStopsChildWriters(t *testing.T) {
	dir := t.TempDir()
	ready, changed := filepath.Join(dir, "ready"), filepath.Join(dir, "changed")
	r := RunCommand(context.Background(), 300*time.Millisecond, "sh", "-c",
		`(printf ready > "$1"; sleep 0.6; printf changed > "$2") & wait`, "sh", ready, changed)
	if !errors.Is(r.Err, context.DeadlineExceeded) {
		t.Fatalf("command error %v, want deadline exceeded", r.Err)
	}
	if data, err := os.ReadFile(ready); err != nil || string(data) != "ready" {
		t.Fatalf("child did not start before the deadline: %v", err)
	}
	// A timed-out builder must not leave children changing files while
	// rollback rebuilds the prior configuration.
	time.Sleep(700 * time.Millisecond)
	if _, err := os.Stat(changed); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("child continued writing after the deadline: %v", err)
	}
}

func TestCollectReadsRecordAndRspamdState(t *testing.T) {
	d := t.TempDir()
	record := filepath.Join(d, "installed.json")
	write(t, record, string(antispam.EncodeRecord("")))
	run := &fakeRun{results: map[string]antispam.CommandResult{
		"rspamadm configdump -j actions":  {Stdout: `{"reject": 15}`},
		"rspamadm configdump -m":          {Stdout: "Modules enabled: dkim\n"},
		"rspamadm configdump -j phishing": {Stdout: `{"phishtank_enabled": false}`},
	}}
	c := testCollector(d, run)
	c.layout.Record = record

	f := c.collect(context.Background(), "/csm-antispam-test-missing/s")

	if f.Record.Missing || f.Record.Err != nil || f.Record.Content != string(antispam.EncodeRecord("")) {
		t.Errorf("record %+v", f.Record)
	}
	if f.RspamdActions.Stdout != `{"reject": 15}` || f.RspamdModules.Stdout != "Modules enabled: dkim\n" ||
		f.RspamdPhishing.Stdout != `{"phishtank_enabled": false}` {
		t.Errorf("rspamd state %+v %+v %+v", f.RspamdActions, f.RspamdModules, f.RspamdPhishing)
	}

	c.layout.Record = filepath.Join(d, "absent.json")
	if f := c.collect(context.Background(), "/csm-antispam-test-missing/s"); !f.Record.Missing || f.Record.Err != nil {
		t.Errorf("absent record %+v", f.Record)
	}
}

// Reconcile checks a disabled host for CSM leftovers every pass, so that
// check runs no command beyond detecting the mail stack once.
func TestCollectInstalledRunsNoCommands(t *testing.T) {
	d := t.TempDir()
	commandLog := filepath.Join(d, "commands")
	stub := filepath.Join(d, "systemctl")
	write(t, stub, "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CSM_TEST_COMMAND_LOG\"\nexit 1\n")
	if err := os.Chmod(stub, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d)
	t.Setenv("CSM_TEST_COMMAND_LOG", commandLog)
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	write(t, filepath.Join(d, "exim.conf"), "generated\n")
	write(t, filepath.Join(d, "installed.json"), string(antispam.EncodeRecord("")))
	run := &fakeRun{}
	c := live()
	c.layout = testCollector(d, run).layout
	c.run = run.run
	c.layout.Targets = []antispam.Target{{Path: filepath.Join(d, "local.d", "rbl.conf"), Kind: antispam.TargetRspamd}}
	detections := 0
	c.stack = func() antispam.MailStack { detections++; return antispam.StackExim }

	f := c.installed()

	if len(run.calls) != 0 || detections != 1 {
		t.Errorf("commands %q, stack detections %d, want none and 1", run.calls, detections)
	}
	if data, err := os.ReadFile(commandLog); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("platform detection ran commands: %q, error %v", data, err)
	}
	if f.GeneratedConf != "generated\n" || f.GeneratedErr != nil ||
		f.Record.Content != string(antispam.EncodeRecord("")) || len(f.Targets) != 1 {
		t.Errorf("facts %+v", f)
	}
}

// With antispam disabled, the leftover check reads the files CSM writes on
// the detected stack, so a Postfix host's milter headers and scope Lua are
// found (TestAssessDisabledFindsPostfixLeftovers requests their removal).
func TestCollectInstalledReadsTheStacksFiles(t *testing.T) {
	d := t.TempDir()
	mkdir(t, filepath.Join(d, "lua.local.d"))
	scope := filepath.Join(d, "lua.local.d", "csm_scope.lua")
	write(t, scope, antispam.LuaManagedHeader+"\n")
	c := testCollector(d, &fakeRun{})
	c.layout.Targets = []antispam.Target{{Path: filepath.Join(d, "local.d", "rbl.conf"), Kind: antispam.TargetRspamd}}
	c.layout.PostfixTargets = []antispam.Target{
		{Path: filepath.Join(d, "local.d", "milter_headers.conf"), Kind: antispam.TargetRspamd},
		{Path: scope, Kind: antispam.TargetRspamdLua},
	}
	for _, stack := range []antispam.MailStack{antispam.StackExim, antispam.StackPostfix} {
		c.stack = func() antispam.MailStack { return stack }
		f := c.installed()
		want := c.layout.Targets
		if stack == antispam.StackPostfix {
			want = c.layout.PostfixTargets
		}
		var got []antispam.Target
		for _, tg := range f.Targets {
			got = append(got, tg.Target)
		}
		if f.Stack != stack || !slices.Equal(got, want) {
			t.Errorf("stack %q: facts for %q with targets %v, want %v", stack, f.Stack, got, want)
		}
		if read := f.Targets[len(f.Targets)-1]; stack == antispam.StackPostfix && (read.Path != scope || read.Missing || read.Err != nil) {
			t.Errorf("scope Lua read as %+v", read)
		}
	}
}

func TestCollectEximSettingsWithACLNames(t *testing.T) {
	d := t.TempDir()
	filter := filepath.Join(d, "filter")
	write(t, filter, "# system filter\n")
	write(t, filepath.Join(d, "exim.conf"), "begin acl\n")
	settings := map[string]string{
		"acl_smtp_data": "data_check", "acl_smtp_rcpt": "rcpt_check",
		"exim_user": "mailnull", "exim_group": "mail", "system_filter": filter,
		"message_size_limit": "50M", "log_file_path": "/var/log/exim_%slog",
	}
	// Exim need not print options in the order they were requested.
	order := []string{"acl_smtp_data", "exim_group", "log_file_path", "acl_smtp_rcpt", "message_size_limit", "system_filter", "exim_user"}
	for _, missing := range append([]string{""}, order...) {
		t.Run("missing="+missing, func(t *testing.T) {
			want := maps.Clone(settings)
			delete(want, missing)
			var out strings.Builder
			for _, key := range order {
				if value, ok := want[key]; ok {
					fmt.Fprintf(&out, "%s = %s\n", key, value)
				}
			}
			run := &fakeRun{results: map[string]antispam.CommandResult{
				"exim -bP message_size_limit log_file_path exim_user exim_group system_filter acl_smtp_rcpt acl_smtp_data": {Stdout: out.String()},
				"rspamadm configdump -j options": {Stdout: `{"max_message": 62914560}`},
			}}
			f := testCollector(d, run).collect(context.Background(), "/csm-antispam-test-missing/s")
			if got := antispam.ParseEximOptions(f.EximSettings.Stdout); !maps.Equal(got, want) {
				t.Errorf("settings = %v, want %v", got, want)
			}
			uid, gid := 47, 12
			if missing == "exim_user" {
				uid = -1
			}
			if missing == "exim_group" {
				gid = -1
			}
			if f.Socket.EximUID != uid || f.Socket.EximGID != gid {
				t.Errorf("Exim identity %d:%d, want %d:%d", f.Socket.EximUID, f.Socket.EximGID, uid, gid)
			}
			var wantProblems []string
			switch missing {
			case "message_size_limit":
				wantProblems = []string{antispam.CodeMessageSize}
			case "log_file_path":
				wantProblems = []string{antispam.CodeEximLog}
			case "system_filter":
				wantProblems = []string{antispam.CodeSpamScoreRules}
			}
			var gotProblems []string
			for _, p := range antispam.CheckHost(f) {
				if p.Code == antispam.CodeMessageSize || p.Code == antispam.CodeEximLog || p.Code == antispam.CodeSpamScoreRules {
					gotProblems = append(gotProblems, p.Code)
					if p.Severity != antispam.Temporary {
						t.Errorf("missing setting reported as %+v", p)
					}
				}
			}
			if !slices.Equal(gotProblems, wantProblems) {
				t.Errorf("settings problems %v, want %v", gotProblems, wantProblems)
			}
			if missing != "system_filter" && (f.SystemFilter != "# system filter\n" || f.SystemFilterErr != nil) {
				t.Errorf("system filter %q, error %v", f.SystemFilter, f.SystemFilterErr)
			}
		})
	}
}

func TestCollectKeepsRspamdStateErrors(t *testing.T) {
	boom := errors.New("configdump failed")
	want := antispam.CommandResult{Stdout: "partial output", Stderr: "diagnostic", Err: boom}
	run := &fakeRun{results: map[string]antispam.CommandResult{
		"rspamadm configdump -j actions":  want,
		"rspamadm configdump -m":          want,
		"rspamadm configdump -j phishing": want,
		"rspamadm configdump -j rbl":      want,
		"rspamadm configdump -j":          want,
	}}
	f := testCollector(t.TempDir(), run).collect(context.Background(), "/csm-antispam-test-missing/s")
	for name, got := range map[string]antispam.CommandResult{
		"actions": f.RspamdActions, "modules": f.RspamdModules, "phishing": f.RspamdPhishing,
		"rbl": f.RspamdRBL, "config": f.RspamdConfig,
	} {
		if got.Stdout != want.Stdout || got.Stderr != want.Stderr || !errors.Is(got.Err, boom) {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
}

func TestCollectReadsFeedFacts(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "resolv.conf"), "nameserver 127.0.0.1\n")
	run := &fakeRun{results: map[string]antispam.CommandResult{
		"rspamadm configdump -j rbl": {Stdout: `{"rbls":{}}`},
		"rspamadm configdump -j":     {Stdout: `{"multimap":{}}`},
		"systemctl show -p LoadState -p User -p Group -p CanReload rspamd.service": {Stdout: "LoadState=loaded\nUser=_rspamd\nGroup=\nCanReload=yes\n"},
	}}
	f := testCollector(d, run).collect(context.Background(), filepath.Join(d, "sock"))
	if f.ResolvConf != "nameserver 127.0.0.1\n" || f.ResolvConfErr != nil {
		t.Fatalf("resolv.conf = %q, %v", f.ResolvConf, f.ResolvConfErr)
	}
	if f.RspamdRBL.Stdout != `{"rbls":{}}` || f.RspamdConfig.Stdout != `{"multimap":{}}` {
		t.Fatalf("configdumps = %+v, %+v", f.RspamdRBL, f.RspamdConfig)
	}
	if f.RspamdGID != 974 {
		t.Fatalf("RspamdGID = %d, want the user's primary group", f.RspamdGID)
	}
	if f.DQSKey != (antispam.KeyFacts{}) {
		t.Fatal("general host collection populated the DQS key facts")
	}
}

func TestServiceGroupPrefersUnitGroup(t *testing.T) {
	c := testCollector(t.TempDir(), &fakeRun{})
	c.gid = lookup(map[string]int{"mail": 12, "rspamdgrp": 900})
	c.primaryGID = lookup(map[string]int{"_rspamd": 974, "979": 974})
	for _, tc := range []struct {
		show string
		err  error
		want int
	}{
		{"LoadState=loaded\nUser=_rspamd\nGroup=rspamdgrp\n", nil, 900},
		{"LoadState=loaded\nUser=_rspamd\nGroup=900\n", nil, 900},
		{"LoadState=loaded\nUser=_rspamd\nGroup=\n", nil, 974},
		// A numeric User is a uid, not its primary gid.
		{"LoadState=loaded\nUser=979\nGroup=\n", nil, 974},
		{"LoadState=loaded\nUser=979\nGroup=rspamdgrp\n", nil, 900},
		{"LoadState=loaded\nUser=12345\nGroup=\n", nil, -1},
		{"LoadState=loaded\nUser=unknown\nGroup=\n", nil, -1},
		{"LoadState=loaded\nUser=_rspamd\nGroup=unknown\n", nil, -1},
		{"LoadState=loaded\nUser=\nGroup=\n", nil, -1},
		// A root-started rspamd drops to a user and group the unit does not show.
		{"LoadState=loaded\nUser=0\nGroup=\n", nil, -1},
		{"LoadState=loaded\nUser=0\nGroup=mail\n", nil, -1},
		{"LoadState=not-found\n", nil, -1},
		{"LoadState=loaded\nUser=_rspamd\nGroup=rspamdgrp\n", errors.New("query failed"), -1},
	} {
		if got := c.serviceGroup(antispam.CommandResult{Stdout: tc.show, Err: tc.err}); got != tc.want {
			t.Errorf("%q = %d, want %d", tc.show, got, tc.want)
		}
	}
}

func TestRspamdLogFacts(t *testing.T) {
	d := t.TempDir()
	logDir := filepath.Join(d, "rspamd")
	mkdir(t, logDir)
	logFile := filepath.Join(logDir, "rspamd.log")
	write(t, logFile, "")
	if err := os.Chmod(logFile, 0o644); err != nil {
		t.Fatal(err)
	}
	dump := func(typ, file string) antispam.CommandResult {
		return antispam.CommandResult{Stdout: `{"logging":{"type":"` + typ + `","filename":"` + file + `","level":"info"}}`}
	}
	l := rspamdLog(dump("file", logFile))
	if l.Err != nil || l.Type != "file" || l.Path != logFile || l.Missing || l.File.Mode.Perm() != 0o644 || len(l.Parents) == 0 {
		t.Fatalf("file log = %+v", l)
	}
	if l := rspamdLog(dump("file", filepath.Join(logDir, "absent.log"))); l.Err != nil || !l.Missing {
		t.Fatalf("absent log = %+v", l)
	}
	if l := rspamdLog(dump("console", "")); l.Err != nil || l.Type != "console" {
		t.Fatalf("console log = %+v", l)
	}
	for _, bad := range []antispam.CommandResult{{Err: errors.New("boom")}, {Stdout: "nope"}, {Stdout: `{"logging":{}}`}, dump("file", "relative.log")} {
		if l := rspamdLog(bad); l.Err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestCollectReadsTheIPMap(t *testing.T) {
	d := t.TempDir()
	c := testCollector(d, &fakeRun{results: map[string]antispam.CommandResult{}})
	c.layout.IPMap = filepath.Join(d, "csm_ip.map")
	if f := c.collect(context.Background(), filepath.Join(d, "missing.sock")); !f.IPMap.Missing || f.IPMap.Err != nil {
		t.Fatalf("absent map = %+v", f.IPMap)
	}
	write(t, c.layout.IPMap, "192.0.2.255 CSM_IP_CANARY:0:g000000000000\n")
	if err := os.Chmod(c.layout.IPMap, 0o640); err != nil {
		t.Fatal(err)
	}
	f := c.collect(context.Background(), filepath.Join(d, "missing.sock"))
	if f.IPMap.Missing || f.IPMap.Err != nil || f.IPMap.File.Mode.Perm() != 0o640 || f.IPMap.File.Path != c.layout.IPMap {
		t.Fatalf("written map = %+v", f.IPMap)
	}
	if len(f.IPMap.Parents) == 0 || f.IPMap.Parents[0].Path != "/" || f.IPMap.Parents[len(f.IPMap.Parents)-1].Path != d {
		t.Fatalf("map directory chain not collected: %+v", f.IPMap.Parents)
	}
	if live().layout.IPMap != ipmap.DefaultPath {
		t.Fatalf("live collector reads %q", live().layout.IPMap)
	}
}

func TestCollectIPMapDoesNotFollowDirectorySymlink(t *testing.T) {
	d := t.TempDir()
	actual := filepath.Join(d, "actual")
	mkdir(t, actual)
	write(t, filepath.Join(actual, "csm_ip.map"), "192.0.2.255 CSM_IP_CANARY:0:g000000000000\n")
	link := filepath.Join(d, "link")
	if err := os.Symlink(actual, link); err != nil {
		t.Fatal(err)
	}
	c := testCollector(d, &fakeRun{results: map[string]antispam.CommandResult{}})
	c.layout.IPMap = filepath.Join(link, "csm_ip.map")
	f := c.collect(context.Background(), filepath.Join(d, "missing.sock"))
	if f.IPMap.Err == nil || f.IPMap.File.Path != "" || len(f.IPMap.Parents) == 0 {
		t.Fatalf("collector followed a map directory symlink: %+v", f.IPMap)
	}
	last := f.IPMap.Parents[len(f.IPMap.Parents)-1]
	if last.Path != link || last.Mode&fs.ModeSymlink == 0 {
		t.Fatalf("unsafe map parent was not recorded: %+v", last)
	}
}

// The collector checks the files CSM writes for the host's mail stack.
func TestCollectTargetsFollowStack(t *testing.T) {
	d := t.TempDir()
	c := testCollector(d, &fakeRun{})
	c.layout.Targets = []antispam.Target{{Path: filepath.Join(d, "exim.target"), Kind: antispam.TargetRspamd}}
	c.layout.PostfixTargets = []antispam.Target{{Path: filepath.Join(d, "postfix.target"), Kind: antispam.TargetRspamd}}
	for stack, want := range map[antispam.MailStack]string{
		antispam.StackExim: "exim.target", antispam.StackPostfix: "postfix.target", antispam.StackNone: "exim.target",
	} {
		c.stack = func() antispam.MailStack { return stack }
		f := c.collect(context.Background(), "/csm-antispam-test-missing/s")
		if len(f.Targets) != 1 || filepath.Base(f.Targets[0].Path) != want {
			t.Errorf("stack %q collected %+v, want %s", stack, f.Targets, want)
		}
	}
	l := live().layout
	if !slices.Equal(l.Targets, antispam.MutationTargets(antispam.StackExim)) ||
		!slices.Equal(l.PostfixTargets, antispam.MutationTargets(antispam.StackPostfix)) {
		t.Errorf("live targets %v / %v", l.Targets, l.PostfixTargets)
	}
}

func TestCollectBoundsIncludeSet(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "first"), "")
	if err := os.Truncate(filepath.Join(d, "first"), maxConfigBytes); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(d, "second"), "FLAG = 1\n")
	write(t, filepath.Join(d, "exim.conf"), ".include_if_exists /first\n.include_if_exists /second\n")
	f := testCollector(d, &fakeRun{}).collect(context.Background(), filepath.Join(d, "sock"))
	if len(f.EximIncludes["/first"].Reveal()) != maxConfigBytes {
		t.Fatal("first include should fit the read bound")
	}
	if _, ok := f.EximIncludes["/second"]; ok {
		t.Error("include set exceeded the configuration read bound")
	}
}

func TestReadEximIncludesStaysInHostRoot(t *testing.T) {
	d := t.TempDir()
	root := filepath.Join(d, "host")
	mkdir(t, root)
	write(t, filepath.Join(d, "outside"), "FLAG = outside\n")
	if err := os.Symlink("../outside", filepath.Join(root, "settings")); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadEximIncludes(root, ".include_if_exists /settings\n")["/settings"]; ok {
		t.Fatal("include resolved outside the selected host root")
	}
}
