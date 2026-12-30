package checks

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

type fakeProc struct {
	ppid        int
	uid         string
	credentials string
	exe         string
	cgroup      string
	tty         int
	// start is the process start in clock ticks since boot.
	start int64
}

// procTable is a /proc with several processes. Every process started long
// before the uptime it reports, so start-time checks pass unless a test says
// otherwise.
type procTable struct {
	mockOS
	procs  map[int]fakeProc
	uptime float64
}

func (m *procTable) proc(name string) (fakeProc, bool) {
	parts := strings.Split(name, "/")
	if len(parts) < 3 {
		return fakeProc{}, false
	}
	pid, err := strconv.Atoi(parts[2])
	if err != nil {
		return fakeProc{}, false
	}
	p, ok := m.procs[pid]
	return p, ok
}

func (m *procTable) ReadFile(name string) ([]byte, error) {
	if name == "/proc/uptime" {
		return []byte(strconv.FormatFloat(m.uptime, 'f', 2, 64) + " 0.00\n"), nil
	}
	p, ok := m.proc(name)
	if !ok {
		return nil, os.ErrNotExist
	}
	switch {
	case strings.HasSuffix(name, "/cgroup"):
		if p.cgroup == "" {
			return []byte("0::/\n"), nil
		}
		return []byte(p.cgroup), nil
	case strings.HasSuffix(name, "/status"):
		credentials := p.credentials
		if credentials == "" {
			credentials = strings.Join([]string{p.uid, p.uid, p.uid, p.uid}, "\t")
		}
		return []byte("Name:\tproc\nUid:\t" + credentials + "\n"), nil
	case strings.HasSuffix(name, "/stat"):
		fields := make([]string, 52)
		for i := range fields {
			fields[i] = "0"
		}
		fields[0], fields[1], fields[2] = "1", "(a (b) c)", "S"
		fields[3] = strconv.Itoa(p.ppid)
		fields[6] = strconv.Itoa(p.tty)
		fields[21] = strconv.FormatInt(p.start, 10)
		return []byte(strings.Join(fields, " ")), nil
	}
	return nil, os.ErrNotExist
}

func (m *procTable) Readlink(name string) (string, error) {
	p, ok := m.proc(name)
	if !ok || !strings.HasSuffix(name, "/exe") || p.exe == "" {
		return "", os.ErrNotExist
	}
	return p.exe, nil
}

func withProcTable(t *testing.T, procs map[int]fakeProc) *procTable {
	t.Helper()
	table := &procTable{procs: procs, uptime: 100000}
	withMockOS(t, table)
	return table
}

const (
	bashPath  = "/usr/bin/bash"
	curlPath  = "/usr/bin/curl"
	lsphpPath = "/opt/alt/php81/usr/bin/lsphp"
)

var restoreWrittenAt = time.Now()

// The incident shape: a web request started a bash loop, which outlived the
// request and was reparented to init. The loop writes the file itself.
func TestRestoreWriterChainStopsADetachedLoop(t *testing.T) {
	withProcTable(t, map[int]fakeProc{
		700: {ppid: 1, uid: "1001", exe: bashPath},
	})
	if got := RestoreWriterChain(700, restoreWrittenAt); !reflect.DeepEqual(got, []int{700}) {
		t.Fatalf("chain = %v, want the loop", got)
	}
}

// A loop that runs a downloader for each write: stopping only the writer
// leaves the loop to start another one.
func TestRestoreWriterChainIncludesTheLoopBehindAWriter(t *testing.T) {
	withProcTable(t, map[int]fakeProc{
		701: {ppid: 700, uid: "1001", exe: curlPath},
		700: {ppid: 1, uid: "1001", exe: bashPath},
	})
	if got := RestoreWriterChain(701, restoreWrittenAt); !reflect.DeepEqual(got, []int{701, 700}) {
		t.Fatalf("chain = %v, want writer then loop", got)
	}
}

// Started by a still-running request: the shell is stopped, the PHP worker
// that serves the site is not.
func TestRestoreWriterChainStopsAtThePHPWorker(t *testing.T) {
	withProcTable(t, map[int]fakeProc{
		701: {ppid: 700, uid: "1001", exe: bashPath},
		700: {ppid: 600, uid: "1001", exe: lsphpPath},
		600: {ppid: 1, uid: "1001", exe: lsphpPath},
	})
	if got := RestoreWriterChain(701, restoreWrittenAt); !reflect.DeepEqual(got, []int{701}) {
		t.Fatalf("chain = %v, want only the shell", got)
	}
}

// PHP code that loops inside a request writes the file from the worker.
func TestRestoreWriterChainStopsAPHPWorkerThatWritesItself(t *testing.T) {
	withProcTable(t, map[int]fakeProc{
		700: {ppid: 600, uid: "1001", exe: lsphpPath},
		600: {ppid: 1, uid: "1001", exe: lsphpPath},
	})
	if got := RestoreWriterChain(700, restoreWrittenAt); !reflect.DeepEqual(got, []int{700}) {
		t.Fatalf("chain = %v, want only the writing worker", got)
	}
}

func TestRestoreWriterChainAcceptsAWebServerOrigin(t *testing.T) {
	withProcTable(t, map[int]fakeProc{
		701: {ppid: 500, uid: "1001", exe: bashPath},
		500: {ppid: 1, uid: "99", exe: "/usr/local/lsws/bin/lshttpd"},
	})
	if got := RestoreWriterChain(701, restoreWrittenAt); !reflect.DeepEqual(got, []int{701}) {
		t.Fatalf("chain = %v, want the shell the web server started", got)
	}
}

// People and scheduled jobs are not stopped: their file is still handled,
// and an operator decides about the session.
func TestRestoreWriterChainLeavesSessionsAlone(t *testing.T) {
	cases := map[string]map[int]fakeProc{
		"terminal": {
			701: {ppid: 700, uid: "1001", exe: bashPath, tty: 34816},
			700: {ppid: 1, uid: "1001", exe: bashPath, tty: 34816},
		},
		"ssh command": {
			701: {ppid: 400, uid: "1001", exe: bashPath},
			400: {ppid: 300, uid: "1001", exe: "/usr/sbin/sshd"},
		},
		"cpanel file manager": {
			701: {ppid: 400, uid: "1001", exe: "/usr/bin/tar"},
			400: {ppid: 1, uid: "1001", exe: "/usr/local/cpanel/cpsrvd"},
		},
		"cron job": {
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 300, uid: "0", exe: "/usr/sbin/crond"},
		},
		"root writer": {
			701: {ppid: 1, uid: "0", exe: bashPath},
		},
		"writer gone": {},
		"unknown parent": {
			701: {ppid: 800, uid: "1001", exe: bashPath},
		},
	}
	for name, procs := range cases {
		t.Run(name, func(t *testing.T) {
			withProcTable(t, procs)
			if got := RestoreWriterChain(701, restoreWrittenAt); got != nil {
				t.Fatalf("chain = %v, want nothing to stop", got)
			}
		})
	}
}

// A writer number that a newer process took over after the write is not the
// writer.
func TestRestoreWriterChainRejectsARecycledPID(t *testing.T) {
	table := withProcTable(t, map[int]fakeProc{
		700: {ppid: 1, uid: "1001", exe: bashPath},
	})
	table.procs[700] = fakeProc{ppid: 1, uid: "1001", exe: bashPath, start: int64(table.uptime * 100)}
	if got := RestoreWriterChain(700, time.Now().Add(-time.Hour)); got != nil {
		t.Fatalf("chain = %v, want nothing for a process newer than the write", got)
	}
}

func restoreKillConfig() *config.Config {
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.KillProcesses = true
	cfg.AutoResponse.DryRun = new(false)
	return cfg
}

// The loop is stopped before the writer, so it cannot start another one.
func TestAutoKillStopsRestoreWritersLoopFirst(t *testing.T) {
	withActionSink(t)
	calls := withSimulatedProcessSignal(t)
	withProcTable(t, map[int]fakeProc{
		701: {ppid: 700, uid: "1001", exe: curlPath},
		700: {ppid: 1, uid: "1001", exe: bashPath},
	})
	f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck, Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: []int{701, 700}}

	actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f})

	if !reflect.DeepEqual(calls.signaled, []int{700, 701}) {
		t.Fatalf("signaled = %v, want loop then writer", calls.signaled)
	}
	if len(actions) != 2 {
		t.Fatalf("actions = %+v, want one per process", actions)
	}
}

// Kill-time checks still apply: a process that turned root or is a cPanel
// service by then is left alone.
func TestAutoKillRechecksRestoreWritersAtKillTime(t *testing.T) {
	withActionSink(t)
	calls := withSimulatedProcessSignal(t)
	withProcTable(t, map[int]fakeProc{
		701: {ppid: 1, uid: "0", exe: bashPath},
		702: {ppid: 1, uid: "1001", exe: "/usr/local/cpanel/cpsrvd"},
	})
	f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck, Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: []int{701, 702}}

	if actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f}); len(actions) != 0 || len(calls.signaled) != 0 {
		t.Fatalf("actions = %+v signaled = %v, want nothing", actions, calls.signaled)
	}
}

func TestAutoKillLeavesRestoreWritersWhenKillIsOff(t *testing.T) {
	calls := withSimulatedProcessSignal(t)
	cfg := restoreKillConfig()
	cfg.AutoResponse.KillProcesses = false
	f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck, Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: []int{700}}

	if actions := AutoKillProcesses(context.Background(), cfg, []alert.Finding{f}); len(actions) != 0 || len(calls.requested) != 0 {
		t.Fatalf("kill_processes off still signaled: %+v %v", actions, calls.requested)
	}
}

func TestRestoreWriterChainRejectsUnsafeOrigins(t *testing.T) {
	cases := map[string]map[int]fakeProc{
		"unknown zero parent": {701: {ppid: 0, uid: "1001", exe: bashPath}},
		"negative parent":     {701: {ppid: -1, uid: "1001", exe: bashPath}},
		"PHP from SSH": {
			701: {ppid: 700, uid: "1001", exe: lsphpPath},
			700: {ppid: 1, uid: "1001", exe: "/usr/sbin/sshd"},
		},
		"shell below PHP from cron": {
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 600, uid: "1001", exe: lsphpPath},
			600: {ppid: 1, uid: "0", exe: "/usr/sbin/crond"},
		},
		"PHP with unknown parent": {701: {ppid: 700, uid: "1001", exe: lsphpPath}},
		"web parent with unreadable credentials": {
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 1, uid: "", exe: "/usr/sbin/httpd"},
		},
		"web parent with terminal": {
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 1, uid: "99", exe: "/usr/sbin/httpd", tty: 34816},
		},
		"web parent from cPanel": {
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 600, uid: "99", exe: "/usr/sbin/httpd"},
			600: {ppid: 1, uid: "1001", exe: "/usr/local/cpanel/cpsrvd"},
		},
		"web parent with unknown parent": {
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 600, uid: "99", exe: "/usr/sbin/httpd"},
		},
		"service under sbin":       {701: {ppid: 1, uid: "1001", exe: "/sbin/service"}},
		"web service under bin":    {701: {ppid: 1, uid: "1001", exe: "/usr/bin/nginx"}},
		"system service under bin": {701: {ppid: 1, uid: "1001", exe: "/usr/bin/dbus-daemon"}},
		"panel service under opt":  {701: {ppid: 1, uid: "1001", exe: "/opt/cpanel/bin/service"}},
		"panel PHP":                {701: {ppid: 1, uid: "1001", exe: "/usr/local/cpanel/3rdparty/bin/php-fpm"}},
	}
	for name, procs := range cases {
		t.Run(name, func(t *testing.T) {
			withProcTable(t, procs)
			if got := RestoreWriterChain(701, time.Now()); got != nil {
				t.Fatalf("unsafe chain accepted: %v", got)
			}
		})
	}
}

func TestAutoKillRestoreRechecksTerminalAndPHPParents(t *testing.T) {
	for _, transition := range []string{"terminal", "PHP parent", "SSH origin"} {
		t.Run(transition, func(t *testing.T) {
			withActionSink(t)
			calls := withSimulatedProcessSignal(t)
			table := withProcTable(t, map[int]fakeProc{
				701: {ppid: 700, uid: "1001", exe: curlPath},
				700: {ppid: 1, uid: "1001", exe: bashPath},
			})
			f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck, Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: RestoreWriterChain(701, time.Now())}
			pinned := signalProcess
			signalProcess = func(ctx context.Context, pid int, sig syscall.Signal, verify func() error) error {
				return pinned(ctx, pid, sig, func() error {
					p := table.procs[700]
					switch transition {
					case "terminal":
						p.tty = 34816
					case "PHP parent":
						p.exe = lsphpPath
					case "SSH origin":
						p.ppid = 600
						table.procs[600] = fakeProc{ppid: 1, uid: "1001", exe: "/usr/sbin/sshd"}
					}
					table.procs[700] = p
					return verify()
				})
			}
			actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f})
			var want []int
			if transition == "PHP parent" {
				want = []int{701}
			}
			if !reflect.DeepEqual(calls.signaled, want) || len(actions) != len(want) {
				t.Fatalf("signaled=%v actions=%v, want %v", calls.signaled, actions, want)
			}
		})
	}
}

func TestAutoKillRestoreRejectsReuseBeforeFinding(t *testing.T) {
	sink := withActionSink(t)
	calls := withSimulatedProcessSignal(t)
	table := withProcTable(t, map[int]fakeProc{700: {ppid: 1, uid: "1001", exe: bashPath}})
	seen := time.Now().Add(-time.Minute)
	f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck,
		Timestamp: time.Now(), WriterObservedAt: seen, WriterChain: RestoreWriterChain(700, seen)}
	if !reflect.DeepEqual(f.WriterChain, []int{700}) {
		t.Fatalf("capture = %v", f.WriterChain)
	}
	// Reuse after the write but before the finding is timestamped.
	p := table.procs[700]
	p.start = int64((table.uptime - 30) * procClockTicks)
	table.procs[700] = p
	if actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f}); len(actions) != 0 || len(calls.signaled) != 0 {
		t.Fatalf("signaled replacement: actions=%v signals=%v", actions, calls.signaled)
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.Refused {
		t.Fatalf("missing refusal: %+v", sink.records)
	}
}

func TestRestoreWriterChainRejectsPrivilegedCredentials(t *testing.T) {
	for _, creds := range []string{"0 1001 1001 1001", "1001 0 1001 1001", "1001 1001 0 1001", "1001 1001 1001 0", "1001 1001", "1001 x 1001 1001"} {
		t.Run(creds, func(t *testing.T) {
			withActionSink(t)
			calls := withSimulatedProcessSignal(t)
			table := withProcTable(t, map[int]fakeProc{700: {ppid: 1, uid: "1001", exe: bashPath}})
			f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck,
				Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: RestoreWriterChain(700, time.Now())}
			p := table.procs[700]
			p.credentials = creds
			table.procs[700] = p
			if chain := RestoreWriterChain(700, time.Now()); chain != nil {
				t.Fatalf("unsafe capture: %v", chain)
			}
			if actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f}); len(actions) != 0 || len(calls.signaled) != 0 {
				t.Fatalf("unsafe kill: actions=%v signals=%v", actions, calls.signaled)
			}
		})
	}
}

func TestRestoreWriterChainBoundsTheEntireAncestry(t *testing.T) {
	for _, webBoundary := range []bool{false, true} {
		procs := make(map[int]fakeProc)
		for i := 0; i <= maxRestoreChainDepth; i++ {
			procs[700+i] = fakeProc{ppid: 701 + i, uid: "1001", exe: bashPath}
		}
		procs[700+maxRestoreChainDepth] = fakeProc{ppid: 1, uid: "1001", exe: bashPath}
		if webBoundary {
			procs[701] = fakeProc{ppid: 702, uid: "1001", exe: lsphpPath}
		}
		withProcTable(t, procs)
		if chain := RestoreWriterChain(700, time.Now()); chain != nil {
			t.Fatalf("over-depth chain accepted: %v", chain)
		}
	}
}

func TestRestoreWriterChainNeverIncludesInit(t *testing.T) {
	withProcTable(t, map[int]fakeProc{1: {ppid: 1, uid: "1001", exe: bashPath}})
	if chain := RestoreWriterChain(1, time.Now()); chain != nil {
		t.Fatalf("init accepted: %v", chain)
	}
}

func TestAutoKillRestoreSurvivesWriterExitAndReparenting(t *testing.T) {
	withActionSink(t)
	calls := withSimulatedProcessSignal(t)
	table := withProcTable(t, map[int]fakeProc{
		701: {ppid: 700, uid: "1001", exe: curlPath},
		700: {ppid: 600, uid: "1001", exe: bashPath},
		600: {ppid: 1, uid: "1001", exe: bashPath},
	})
	f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck,
		Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: RestoreWriterChain(701, time.Now())}
	delete(table.procs, 701)
	pinned := signalProcess
	signalProcess = func(ctx context.Context, pid int, sig syscall.Signal, verify func() error) error {
		err := pinned(ctx, pid, sig, verify)
		if err == nil {
			delete(table.procs, pid)
			for child, proc := range table.procs {
				if proc.ppid == pid {
					proc.ppid = 1
					table.procs[child] = proc
				}
			}
		}
		return err
	}
	actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f})
	if !reflect.DeepEqual(calls.signaled, []int{600, 700}) || len(actions) != 2 {
		t.Fatalf("actions=%v signals=%v", actions, calls.signaled)
	}
}

func TestRestoreWriterEvidenceIsNotReplayed(t *testing.T) {
	f := alert.Finding{WriterChain: []int{700}, WriterObservedAt: time.Now()}
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var replay alert.Finding
	if err := json.Unmarshal(data, &replay); err != nil {
		t.Fatal(err)
	}
	if len(replay.WriterChain) != 0 || !replay.WriterObservedAt.IsZero() {
		t.Fatalf("process evidence persisted: %s", data)
	}
}

func TestAutoKillLegacyPolicyAndActionText(t *testing.T) {
	for _, check := range []string{"fake_kernel_thread", "suspicious_process", "php_suspicious_execution"} {
		target := "/tmp/evil"
		if check == "php_suspicious_execution" {
			target = lsphpPath
		}
		for _, exe := range []string{target, bashPath, "/usr/local/cpanel/cpsrvd", "/opt/cpanel/ea-php84/root/usr/bin/lsphp"} {
			t.Run(check+exe, func(t *testing.T) {
				sink := withActionSink(t)
				calls := withSimulatedProcessSignal(t)
				table := withWebProcTable(t, map[int]fakeProc{700: {ppid: 1, uid: "1001", exe: exe}}, nil)
				table.cmdlines = map[int]string{700: "lsphp:/tmp/task.php\x00"}
				f := alert.Finding{Severity: alert.Critical, Check: check, PID: 700, Message: "original", Timestamp: time.Now()}
				actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f})
				wantResult := actionlog.Refused
				if exe == target {
					wantResult = actionlog.Applied
					if !reflect.DeepEqual(calls.signaled, []int{700}) || len(actions) != 1 {
						t.Fatalf("actions=%v signals=%v", actions, calls.signaled)
					}
					if actions[0].Message != "AUTO-KILL: Process 700 killed (was: "+check+")" || actions[0].Details != "Original finding: original\nProcess: "+target+" (UID: 1001)" {
						t.Fatalf("action text changed: %+v", actions[0])
					}
				} else if len(actions) != 0 || len(calls.signaled) != 0 {
					t.Fatalf("safe exe killed: %v", actions)
				}
				if len(sink.records) != 1 {
					t.Fatalf("records=%+v", sink.records)
				}
				rec := sink.records[0]
				if rec.Op != "respond.kill_process" || rec.Target != "pid 700" || rec.ActorDetail != exe || rec.Reason != check || rec.Result != wantResult || rec.FindingID != alert.FindingID(f) {
					t.Fatalf("record changed: %+v", rec)
				}
			})
		}
	}
}

func TestRestoreWriterChainRejectsPHPWriterOwnerChange(t *testing.T) {
	table := withProcTable(t, map[int]fakeProc{700: {ppid: 1, uid: "1001", exe: lsphpPath}})
	reads := 0
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			if name == "/proc/700/status" {
				reads++
				if reads > 1 {
					p := table.procs[700]
					p.uid = "0"
					table.procs[700] = p
				}
			}
			return table.ReadFile(name)
		},
		readlink: table.Readlink,
	})
	if chain := RestoreWriterChain(700, time.Now()); chain != nil {
		t.Fatalf("root PHP writer accepted: %v", chain)
	}
}

func TestAutoKillRestoreParentExecsPHPDuringVerification(t *testing.T) {
	withActionSink(t)
	calls := withSimulatedProcessSignal(t)
	table := withProcTable(t, map[int]fakeProc{
		701: {ppid: 700, uid: "1001", exe: curlPath},
		700: {ppid: 1, uid: "1001", exe: bashPath},
	})
	f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck,
		Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: RestoreWriterChain(701, time.Now())}
	withMockOS(t, &mockOS{
		readFile: table.ReadFile,
		readlink: func(name string) (string, error) {
			exe, err := table.Readlink(name)
			if name == "/proc/700/exe" {
				p := table.procs[700]
				p.exe = lsphpPath
				table.procs[700] = p
			}
			return exe, err
		},
	})
	actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f})
	if !reflect.DeepEqual(calls.signaled, []int{701}) || len(actions) != 1 {
		t.Fatalf("PHP parent killed: actions=%v signals=%v", actions, calls.signaled)
	}
}

func TestRestoreWriterChainProtectsServiceLocations(t *testing.T) {
	for _, exe := range []string{
		"/usr/local/sbin/service", "/usr/lib/openssh/sftp-server", "/lib/service/worker",
		"/usr/bin/redis-server", "/usr/bin/valkey-server", "/usr/bin/memcached",
		"/usr/bin/mysqld", "/usr/bin/mariadbd", "/usr/bin/postgres",
	} {
		t.Run(exe, func(t *testing.T) {
			withProcTable(t, map[int]fakeProc{700: {ppid: 1, uid: "1001", exe: exe}})
			if chain := RestoreWriterChain(700, time.Now()); chain != nil {
				t.Fatalf("service selected: %v", chain)
			}
		})
	}
}

func TestAutoKillRestorePHPWriterOnly(t *testing.T) {
	for _, exe := range []string{lsphpPath, "/usr/sbin/php-fpm", "/usr/local/lsws/lsphp83/bin/lsphp", "/opt/cpanel/ea-php83/root/usr/sbin/php-fpm"} {
		t.Run(exe, func(t *testing.T) {
			withActionSink(t)
			calls := withSimulatedProcessSignal(t)
			withProcTable(t, map[int]fakeProc{
				700: {ppid: 600, uid: "1001", exe: exe},
				600: {ppid: 1, uid: "0", exe: "/usr/sbin/php-fpm"},
			})
			f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck,
				Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: RestoreWriterChain(700, time.Now())}
			if !reflect.DeepEqual(f.WriterChain, []int{700}) {
				t.Fatalf("chain=%v", f.WriterChain)
			}
			actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f})
			if !reflect.DeepEqual(calls.signaled, []int{700}) || len(actions) != 1 {
				t.Fatalf("actions=%v signals=%v", actions, calls.signaled)
			}
		})
	}
}

// cPanel's PHP command-line binary lives under /opt/cpanel but runs account
// scripts, such as a loop a webshell started with "php loop.php &". Its
// ancestry, not its install path, decides.
func TestRestoreWriterChainStopsADetachedPHPScript(t *testing.T) {
	for _, exe := range []string{"/opt/cpanel/ea-php84/root/usr/bin/php", "/opt/alt/php81/usr/bin/php"} {
		t.Run(exe, func(t *testing.T) {
			withProcTable(t, map[int]fakeProc{
				700: {ppid: 1, uid: "1001", exe: exe},
			})
			if got := RestoreWriterChain(700, restoreWrittenAt); !reflect.DeepEqual(got, []int{700}) {
				t.Fatalf("chain = %v, want the detached PHP script", got)
			}
		})
	}
}

// The same binary run for a cPanel task stays protected by its ancestry.
func TestRestoreWriterChainLeavesPHPRunByCPanel(t *testing.T) {
	withProcTable(t, map[int]fakeProc{
		701: {ppid: 400, uid: "1001", exe: "/opt/cpanel/ea-php84/root/usr/bin/php"},
		400: {ppid: 1, uid: "0", exe: "/usr/local/cpanel/3rdparty/wp-toolkit/bin/wpt-panopticon"},
	})
	if got := RestoreWriterChain(701, restoreWrittenAt); got != nil {
		t.Fatalf("chain = %v, want nothing for a cPanel task", got)
	}
}

// The finding for a file written back says how the writer came to run, so the
// operator can tell an account's own restore from a loop.
func TestRestoreWriterOrigin(t *testing.T) {
	const tty = 34816
	for _, tc := range []struct {
		name  string
		procs map[int]fakeProc
		want  string
	}{
		{"ssh", map[int]fakeProc{
			800: {ppid: 700, uid: "1001", exe: "/usr/bin/cp", tty: tty},
			700: {ppid: 600, uid: "1001", exe: bashPath, tty: tty},
			600: {ppid: 1, uid: "0", exe: "/usr/sbin/sshd"},
		}, "an SSH session"},
		{"cpanel", map[int]fakeProc{
			800: {ppid: 600, uid: "1001", exe: "/usr/local/cpanel/uapi"},
			600: {ppid: 1, uid: "0", exe: "/usr/local/cpanel/cpsrvd"},
		}, "cPanel"},
		{"cron", map[int]fakeProc{
			800: {ppid: 700, uid: "1001", exe: "/opt/cpanel/ea-php84/root/usr/bin/php"},
			700: {ppid: 600, uid: "1001", exe: "/bin/sh"},
			600: {ppid: 1, uid: "0", exe: "/usr/sbin/crond"},
		}, "cron"},
		{"ftp", map[int]fakeProc{
			800: {ppid: 600, uid: "1001", exe: "/usr/sbin/pure-ftpd"},
			600: {ppid: 1, uid: "0", exe: "/usr/sbin/pure-ftpd"},
		}, "an FTP session"},
		{"web request", map[int]fakeProc{
			800: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 600, uid: "1001", exe: lsphpPath},
			600: {ppid: 1, uid: "0", exe: "/usr/local/lsws/bin/lshttpd"},
		}, "a web request"},
		{"detached loop", map[int]fakeProc{
			800: {ppid: 700, uid: "1001", exe: curlPath},
			700: {ppid: 1, uid: "1001", exe: bashPath},
		}, "a process detached under init"},
		{"local terminal", map[int]fakeProc{
			800: {ppid: 1, uid: "1001", exe: bashPath, tty: tty},
		}, "a terminal session"},
		{"untraceable", map[int]fakeProc{
			800: {ppid: 700, uid: "1001", exe: bashPath},
		}, "a process CSM could not trace"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withProcTable(t, tc.procs)
			if got := RestoreWriterOrigin(800); got != tc.want {
				t.Fatalf("origin = %q, want %q", got, tc.want)
			}
		})
	}
}

// A PHP server binary can also run a scheduled or interactive script. Its
// presence must not hide the session farther up the ancestry.
func TestRestoreWriterOriginPrefersSessionsAbovePHP(t *testing.T) {
	for _, session := range []struct {
		exe  string
		tty  int
		want string
	}{
		{"/usr/sbin/sshd-session", 0, "an SSH session"},
		{"/usr/local/cpanel/cpsrvd", 0, "cPanel"},
		{"/usr/sbin/crond", 0, "cron"},
		{"/usr/sbin/proftpd", 0, "an FTP session"},
		{bashPath, 34816, "a terminal session"},
	} {
		t.Run(session.want, func(t *testing.T) {
			withProcTable(t, map[int]fakeProc{
				800: {ppid: 700, exe: bashPath},
				700: {ppid: 600, exe: lsphpPath},
				600: {ppid: 1, exe: session.exe, tty: session.tty},
			})
			if got := RestoreWriterOrigin(800); got != session.want {
				t.Fatalf("origin = %q, want %q", got, session.want)
			}
		})
	}
}

func TestRestoreWriterOriginIncompletePHPAncestry(t *testing.T) {
	withProcTable(t, map[int]fakeProc{800: {ppid: 700, exe: lsphpPath}})
	if got := RestoreWriterOrigin(800); got != "a process CSM could not trace" {
		t.Fatalf("incomplete ancestry reported as %q", got)
	}
}

// Origin capture runs on event intake, so even cycles and ancestry beyond a
// web worker must stay within the same small proc-read budget.
func TestRestoreWriterOriginBoundsProcReads(t *testing.T) {
	for _, cycle := range []bool{false, true} {
		t.Run(strconv.FormatBool(cycle), func(t *testing.T) {
			procs := make(map[int]fakeProc)
			for i := 0; i < maxRestoreChainDepth; i++ {
				procs[800+i] = fakeProc{ppid: 801 + i, exe: lsphpPath}
			}
			if cycle {
				procs[800] = fakeProc{ppid: 800, exe: lsphpPath}
			}
			table := withProcTable(t, procs)
			reads, links := 0, 0
			withMockOS(t, &mockOS{
				readFile: func(name string) ([]byte, error) {
					reads++
					if reads > maxRestoreChainDepth {
						t.Fatal("origin exceeded proc read budget")
					}
					return table.ReadFile(name)
				},
				readlink: func(name string) (string, error) {
					links++
					if links > maxRestoreChainDepth {
						t.Fatal("origin exceeded proc readlink budget")
					}
					return table.Readlink(name)
				},
			})
			if got := RestoreWriterOrigin(800); got != "a process CSM could not trace" {
				t.Fatalf("incomplete ancestry reported as %q", got)
			}
		})
	}
}

// EL8 runs every python3 script through this libexec binary, so its path does
// not make an account's script a system service.
func TestRestoreWriterChainStopsAnEL8PythonScript(t *testing.T) {
	const python = "/usr/libexec/platform-python3.6"
	for _, tc := range []struct {
		name  string
		procs map[int]fakeProc
		want  []int
	}{
		{"python elsewhere", map[int]fakeProc{701: {ppid: 1, uid: "1001", exe: "/usr/bin/python3.12"}}, []int{701}},
		{"detached script", map[int]fakeProc{701: {ppid: 1, uid: "1001", exe: python}}, []int{701}},
		{"replaced by an update", map[int]fakeProc{701: {ppid: 1, uid: "1001", exe: python + " (deleted)"}}, []int{701}},
		{"script behind a downloader", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: curlPath},
			700: {ppid: 1, uid: "1001", exe: python},
		}, []int{701, 700}},
		{"other libexec service", map[int]fakeProc{701: {ppid: 1, uid: "1001", exe: "/usr/libexec/platform-python3.6-helper"}}, nil},
		{"copy in a panel directory", map[int]fakeProc{701: {ppid: 1, uid: "1001", exe: "/usr/local/cpanel/bin/platform-python3.6"}}, nil},
		{"root script", map[int]fakeProc{701: {ppid: 1, uid: "0", exe: python}}, nil},
		{"root service parent", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 1, uid: "0", exe: python},
		}, nil},
		{"system account", map[int]fakeProc{
			701: {ppid: 700, uid: "99", exe: bashPath},
			700: {ppid: 1, uid: "99", exe: python},
		}, nil},
		{"unmapped user", map[int]fakeProc{701: {ppid: 1, uid: "65534", exe: python}}, nil},
		{"service running as the account", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 1, uid: "1001", exe: python, cgroup: "1:name=systemd:/system.slice/backup.service\n"},
		}, nil},
		{"web server started by root service", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: bashPath},
			700: {ppid: 600, uid: "99", exe: "/usr/sbin/httpd"},
			600: {ppid: 1, uid: "0", exe: python},
		}, nil},
		{"PHP worker started by account service", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: lsphpPath},
			700: {ppid: 1, uid: "1001", exe: python + " (deleted)"},
		}, nil},
		{"web request starts script", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: python, cgroup: "0::/system.slice/httpd.service\n"},
			700: {ppid: 1, uid: "99", exe: "/usr/sbin/httpd"},
		}, []int{701}},
		{"terminal", map[int]fakeProc{701: {ppid: 1, uid: "1001", exe: python, tty: 34817}}, nil},
		{"started by cron", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: python},
			700: {ppid: 1, uid: "0", exe: "/usr/sbin/crond"},
		}, nil},
		{"started over SSH", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: python},
			700: {ppid: 1, uid: "0", exe: "/usr/sbin/sshd"},
		}, nil},
		{"started by cPanel", map[int]fakeProc{
			701: {ppid: 700, uid: "1001", exe: python},
			700: {ppid: 1, uid: "0", exe: "/usr/local/cpanel/cpsrvd"},
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withProcTable(t, tc.procs)
			if got := RestoreWriterChain(701, restoreWrittenAt); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("chain = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRestoreWriterEL8PythonRequiresServiceInformation(t *testing.T) {
	table := withProcTable(t, map[int]fakeProc{
		701: {ppid: 1, uid: "1001", exe: "/usr/libexec/platform-python"},
	})
	withMockOS(t, &mockOS{
		readlink: table.Readlink,
		readFile: func(name string) ([]byte, error) {
			if name == "/proc/701/cgroup" {
				return nil, os.ErrPermission
			}
			return table.ReadFile(name)
		},
	})
	if got := RestoreWriterChain(701, restoreWrittenAt); got != nil {
		t.Fatalf("chain = %v with unreadable service information", got)
	}
}

func TestAutoKillRestoreWriterRechecksEL8PythonService(t *testing.T) {
	for _, moved := range []bool{false, true} {
		t.Run("moved="+strconv.FormatBool(moved), func(t *testing.T) {
			withActionSink(t)
			calls := withSimulatedProcessSignal(t)
			table := withProcTable(t, map[int]fakeProc{
				701: {ppid: 700, uid: "1001", exe: curlPath},
				700: {ppid: 1, uid: "1001", exe: "/usr/libexec/platform-python3.6", cgroup: "1:name=systemd:/system.slice/ea-php84-php-fpm.service\n"},
			})
			if moved {
				table.procs[700] = fakeProc{ppid: 1, uid: "1001", exe: bashPath}
			}
			seen := time.Now()
			f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck,
				Timestamp: seen, WriterObservedAt: seen, WriterChain: RestoreWriterChain(701, seen)}
			if !reflect.DeepEqual(f.WriterChain, []int{701, 700}) {
				t.Fatalf("capture = %v, want writer and loop", f.WriterChain)
			}
			want := []int{700, 701}
			if moved {
				table.procs[700] = fakeProc{ppid: 1, uid: "1001", exe: "/usr/libexec/platform-python3.6", cgroup: "0::/system.slice/backup.service\n"}
				want = nil
			}
			actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f})
			if !reflect.DeepEqual(calls.signaled, want) || len(actions) != len(want) {
				t.Fatalf("signaled = %v, actions = %v, want %v", calls.signaled, actions, want)
			}
		})
	}
}

// The interpreter's path must not decide: the same shell below the same script
// is stopped where python3 lives in /usr/bin. Only the shell is.
func TestDetachedShellUnderEL8Python(t *testing.T) {
	for _, tc := range []struct {
		name, exe, unit string
		want            []int
	}{
		{"python elsewhere", "/usr/bin/python3.12", "lshttpd.service", []int{701}},
		{"account script", "/usr/libexec/platform-python3.6", "lshttpd.service", []int{701}},
		{"service running as the account", "/usr/libexec/platform-python3.6", "backup.service", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withActionSink(t)
			calls := withSimulatedProcessSignal(t)
			withWebProcTable(t, map[int]fakeProc{
				701: {ppid: 700, uid: "1001", exe: bashPath},
				700: {ppid: 1, uid: "1001", exe: tc.exe, cgroup: "0::/system.slice/" + tc.unit + "\n"},
			}, map[int][]string{701: {socketFD(5001)}})
			ctx := context.Background()
			findings := CheckDetachedWebProcesses(ctx, &config.Config{}, nil)
			if got := detachedPIDs(findings); !reflect.DeepEqual(got, map[int][]int{701: tc.want}) {
				t.Errorf("detached chains = %v, want %v for the shell", got, tc.want)
			}
			// A Python service could also appear after capture, before the signal.
			f := alert.Finding{Severity: alert.Critical, Check: DetachedWebProcessCheck,
				Timestamp: time.Now(), WriterObservedAt: time.Now(), WriterChain: []int{701}}
			actions := AutoKillProcesses(ctx, restoreKillConfig(), []alert.Finding{f})
			if !reflect.DeepEqual(calls.signaled, tc.want) || (len(actions) > 0) != (len(tc.want) > 0) {
				t.Fatalf("signaled = %v, actions = %v, want %v", calls.signaled, actions, tc.want)
			}
		})
	}
}

func TestEL8PythonScriptFromAWebServiceIsStoppable(t *testing.T) {
	for unit, want := range map[string]bool{
		"httpd.service": true, "lshttpd.service": true, "lsws.service": true, "nginx.service": true,
		"php-fpm.service": true, "php8.2-fpm.service": true, "ea-php84-php-fpm.service": true,
		"alt-php81-fpm.service": true, "php81-php-fpm.service": true,
		"plesk-php82-fpm.service": true, "php-fpm82.service": true,
		"php82-fpm.service": true, "php7.4-fpm.service": true,
		"plesk-php-fpm.service": false, "plesk-php..-fpm.service": false,
		"php8..2-fpm.service": false, "php-php-fpm.service": false,
		"php8.2-fpm82.service": false, "ea-php84-php-fpm82.service": false,
		"plesk-php82-php-fpm.service": false, "alt-php81-fpm82.service": false,
		"cpanel_php_fpm.service": false, "crond.service": false, "php-fpm-exporter.service": false,
		"my-httpd.service": false, "user@1001.service": false,
	} {
		withProcTable(t, map[int]fakeProc{701: {ppid: 1, uid: "1001",
			exe: "/usr/libexec/platform-python3.6", cgroup: "0::/system.slice/" + unit + "\n"}})
		if got := RestoreWriterChain(701, restoreWrittenAt) != nil; got != want {
			t.Errorf("%s: stoppable = %v, want %v", unit, got, want)
		}
	}
}

func TestEL8PythonRequiresUnambiguousServiceInformation(t *testing.T) {
	for _, tc := range []struct {
		name, cgroup string
		want         bool
	}{
		{"legacy web", "2:cpu,cpuacct:/\n1:name=systemd:/system.slice/plesk-php82-fpm.service\n", true},
		{"unrelated controller", "2:cpu:/limits.service\n1:name=systemd:/system.slice/php-fpm.service\n", true},
		{"hybrid web", "1:name=systemd:/system.slice/php-fpm82.service\n0::/\n", true},
		{"no service", "1:name=systemd:/\n", true},
		{"missing systemd hierarchy", "2:pids:/system.slice/backup.service\n", false},
		{"malformed", "0::\n", false},
		{"invalid hierarchy", "x:name=systemd:/\n", false},
		{"deleted service", "0::/system.slice/backup.service (deleted)\n", false},
		{"conflicting hierarchies", "1:name=systemd:/system.slice/php-fpm82.service\n0::/system.slice/backup.service\n", false},
		{"nested service", "0::/system.slice/plesk-php82-fpm.service/backup.service\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withProcTable(t, map[int]fakeProc{
				701: {ppid: 700, uid: "1001", exe: bashPath},
				700: {ppid: 1, uid: "1001", exe: "/usr/libexec/platform-python3.6", cgroup: tc.cgroup},
			})
			var want []int
			if tc.want {
				want = []int{701, 700}
			}
			if got := RestoreWriterChain(701, restoreWrittenAt); !reflect.DeepEqual(got, want) {
				t.Fatalf("chain = %v, want %v", got, want)
			}
		})
	}
}

// The service decides only for the EL8 interpreter. Any other loop that
// restores a removed file is stopped wherever it was started, or an attacker
// could keep one running by starting it from cron.
func TestRestoreWriterChainIgnoresTheServiceOfOtherPrograms(t *testing.T) {
	for _, unit := range []string{"crond.service", "cron.service", "user@1001.service", "apache2@shop.service", "backup.service"} {
		cgroup := "0::/system.slice/" + unit + "\n"
		for _, exe := range []string{bashPath, "/usr/bin/python3.12", "/opt/cpanel/ea-php84/root/usr/bin/php", lsphpPath} {
			t.Run(unit+exe, func(t *testing.T) {
				withProcTable(t, map[int]fakeProc{701: {ppid: 1, uid: "1001", exe: exe, cgroup: cgroup}})
				if got := RestoreWriterChain(701, restoreWrittenAt); !reflect.DeepEqual(got, []int{701}) {
					t.Fatalf("chain = %v, want the loop", got)
				}
			})
		}
	}
}

func TestAutoKillRestoreLoopNeedsNoServiceLookup(t *testing.T) {
	withActionSink(t)
	calls := withSimulatedProcessSignal(t)
	table := withProcTable(t, map[int]fakeProc{
		701: {ppid: 700, uid: "1001", exe: curlPath},
		700: {ppid: 1, uid: "1001", exe: phpCLIPath},
	})
	withMockOS(t, &mockOS{
		readlink: table.Readlink,
		readFile: func(name string) ([]byte, error) {
			if strings.HasSuffix(name, "/cgroup") {
				t.Fatalf("unexpected service lookup at %s", name)
			}
			return table.ReadFile(name)
		},
	})
	seen := time.Now()
	f := alert.Finding{Severity: alert.Critical, Check: RemovedFileRestoredCheck,
		Timestamp: seen, WriterObservedAt: seen, WriterChain: RestoreWriterChain(701, seen)}
	actions := AutoKillProcesses(context.Background(), restoreKillConfig(), []alert.Finding{f})
	if !reflect.DeepEqual(calls.signaled, []int{700, 701}) || len(actions) != 2 {
		t.Fatalf("signaled = %v, actions = %v, want loop then writer", calls.signaled, actions)
	}
}

func TestDetachedShellRechecksOnlyLiveEL8PythonAncestors(t *testing.T) {
	const web = "1:name=systemd:/system.slice/plesk-php82-fpm.service\n"
	const cron = "1:name=systemd:/system.slice/crond.service\n"
	for _, exited := range []bool{false, true} {
		t.Run("exited="+strconv.FormatBool(exited), func(t *testing.T) {
			withActionSink(t)
			withRespawnMemory(t)
			calls := withSimulatedProcessSignal(t)
			table := withWebProcTable(t, map[int]fakeProc{
				701: {ppid: 700, uid: "1001", exe: bashPath, cgroup: web},
				700: {ppid: 1, uid: "1001", exe: "/usr/libexec/platform-python3.6", cgroup: web},
			}, map[int][]string{701: {socketFD(5001)}})
			ctx := context.Background()
			findings := CheckDetachedWebProcesses(ctx, &config.Config{}, nil)
			if got := detachedPIDs(findings); !reflect.DeepEqual(got, map[int][]int{701: {701}}) {
				t.Fatalf("captured %v, want only the shell", got)
			}

			// Both processes move before verification. Only the live
			// interpreter's membership can protect the shell.
			parent, shell := table.procs[700], table.procs[701]
			parent.cgroup, shell.cgroup = cron, cron
			table.procs[700] = parent
			var want []int
			if exited {
				delete(table.procs, 700)
				shell.ppid = 1
				want = []int{701}
			}
			table.procs[701] = shell
			if got := RestoreWriterChain(701, restoreWrittenAt); !reflect.DeepEqual(got, want) {
				t.Errorf("restore chain = %v, want %v", got, want)
			}
			actions := AutoKillProcesses(ctx, restoreKillConfig(), findings)
			if !reflect.DeepEqual(calls.signaled, want) || len(actions) != len(want) {
				t.Fatalf("signaled = %v, actions = %v, want %v", calls.signaled, actions, want)
			}
		})
	}
}
