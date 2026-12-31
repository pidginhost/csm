package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/processctx"
)

// setFTPServerFresh fixes whether the running pure-ftpd started after its
// configuration last changed.
func setFTPServerFresh(t *testing.T, fresh bool) {
	t.Helper()
	old := pureFTPDServerFresh
	pureFTPDServerFresh = func([]string) bool { return fresh }
	t.Cleanup(func() { pureFTPDServerFresh = old })
}

const (
	ftpBoot      = "0f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b"
	ftpOtherBoot = "7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d"
)

func ftpProc(t *testing.T, bootID string, drift int) *processctx.ProcReader {
	t.Helper()
	return ftpProcWithClock(t, bootID, drift, 0)
}

func ftpProcWithClock(t *testing.T, bootID string, drift int, shift time.Duration) *processctx.ProcReader {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "sys/kernel/random/boot_id")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(bootID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if shift != 0 {
		if err := os.Mkdir(filepath.Join(root, "self"), 0o700); err != nil {
			t.Fatal(err)
		}
		data := fmt.Appendf(nil, "boottime %d %d\n", shift/time.Second, shift%time.Second)
		if err := os.WriteFile(filepath.Join(root, "self/timens_offsets"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stat := fmt.Sprintf("btime %d\n", 1700000000+drift-int(shift/time.Second))
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte(stat), 0o600); err != nil {
		t.Fatal(err)
	}
	return processctx.NewProcReader(root, time.Second)
}

func noFTPRecord() string { return "" }

// pure-ftpd reads DontResolve only when it starts. A server started before
// its configuration last changed may still resolve names whatever the file
// says now, so its root failures only alert, and the daemon says so once.
func TestFTPNumericPeerProbeNeedsFreshServer(t *testing.T) {
	logs := captureCSMLog(t)
	setFTPServerFresh(t, false)
	probe := newFTPNumericPeerProbe(func() ([]string, []string) { return []string{"pure-ftpd.conf"}, nil })
	if first, again := probe(), probe(); first || again {
		t.Fatal("a server that predates its configuration was trusted")
	}
	setFTPServerFresh(t, true)
	if !probe() {
		t.Fatal("a server started after its configuration was rejected")
	}
	setFTPServerFresh(t, false)
	if probe() {
		t.Fatal("a stale server was trusted again")
	}
	const warning = "pure-ftpd started before its configuration last changed"
	if got := strings.Count(logs(), warning); got != 2 {
		t.Fatalf("stale warnings = %d, want one per change into the stale state", got)
	}
}

// The freshness check rescans processes only when the server it remembers
// is gone, at most once per rescan period, and fails closed meanwhile, when
// no server runs, or when a source cannot be read.
func TestPureFTPDFreshness(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "pure-ftpd.conf")
	if err := os.WriteFile(conf, []byte("DontResolve yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed := time.Now()
	clock := &staticClock{t: changed}
	type server struct {
		pid     int
		started time.Time
	}
	running := server{10, changed.Add(time.Hour)}
	scans := 0
	alive := map[int]time.Time{10: running.started}
	fresh := newPureFTPDFreshness(ftpProc(t, ftpBoot, 0), func() (int, time.Time, bool) {
		scans++
		return running.pid, running.started, running.pid != 0
	}, func(pid int) (time.Time, bool) {
		at, ok := alive[pid]
		return at, ok
	}, clock.Now, noFTPRecord)

	if first, again := fresh([]string{conf}), fresh([]string{conf}); !first || !again {
		t.Fatal("a server started after the configuration was rejected")
	}
	if scans != 1 {
		t.Fatalf("scans = %d, want the server remembered while it runs", scans)
	}

	// The remembered server exited and an older one is left.
	delete(alive, 10)
	running = server{11, changed.Add(-time.Hour)}
	alive[11] = running.started
	if fresh([]string{conf}) || scans != 1 {
		t.Fatalf("within the rescan period: scans = %d, want a closed answer without a scan", scans)
	}
	clock.advance(pureFTPDRescanEvery)
	if fresh([]string{conf}) {
		t.Fatal("a server older than its configuration was trusted")
	}
	if scans != 2 {
		t.Fatalf("scans = %d, want a rescan after the server exited", scans)
	}

	delete(alive, 11)
	running = server{}
	clock.advance(pureFTPDRescanEvery)
	if first, again := fresh([]string{conf}), fresh([]string{conf}); first || again {
		t.Fatal("no running server was trusted")
	}
	if scans != 3 {
		t.Fatalf("scans = %d, want one scan per period while no server runs", scans)
	}

	running = server{12, changed.Add(time.Hour)}
	alive[12] = running.started
	clock.advance(pureFTPDRescanEvery)
	if fresh([]string{conf, filepath.Join(filepath.Dir(conf), "gone")}) {
		t.Fatal("an unreadable source was trusted")
	}
	if !fresh([]string{conf}) {
		t.Fatal("a server started after the configuration was rejected after a rescan")
	}
}

func TestPureFTPDFreshnessChangeDuringScan(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "pure-ftpd.conf")
	if err := os.WriteFile(conf, []byte("DontResolve yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(time.Hour)
	scans := 0
	fresh := newPureFTPDFreshness(ftpProc(t, ftpBoot, 0), func() (int, time.Time, bool) {
		scans++
		later := started.Add(time.Hour)
		if err := os.Chtimes(conf, later, later); err != nil {
			t.Fatal(err)
		}
		return 10, started, true
	}, func(int) (time.Time, bool) { return started, true }, time.Now, noFTPRecord)
	if fresh([]string{conf}) {
		t.Fatal("a configuration changed during the scan was approved")
	}
	if fresh([]string{conf}) || scans != 1 {
		t.Fatal("a future modification time bypassed freshness or caused a rescan")
	}
}

func TestPureFTPDFreshnessValidatesScannedProcess(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "pure-ftpd.conf")
	if err := os.WriteFile(conf, []byte("DontResolve yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(time.Hour)
	fresh := newPureFTPDFreshness(ftpProc(t, ftpBoot, 0), func() (int, time.Time, bool) { return 10, started, true },
		func(int) (time.Time, bool) { return time.Time{}, false }, time.Now, noFTPRecord)
	if fresh([]string{conf}) {
		t.Fatal("a process that exited during the scan was approved")
	}
}

func TestFTPNumericPeerProbeChangeDuringFreshness(t *testing.T) {
	enabled := true
	old := pureFTPDServerFresh
	pureFTPDServerFresh = func([]string) bool { enabled = false; return true }
	t.Cleanup(func() { pureFTPDServerFresh = old })
	probe := newFTPNumericPeerProbe(func() ([]string, []string) {
		if enabled {
			return []string{"pure-ftpd.conf"}, nil
		}
		return []string{"pure-ftpd.conf"}, []string{"pure-ftpd.conf"}
	})
	if probe() {
		t.Fatal("DontResolve disabled during the process probe was approved")
	}
}

func TestPureFTPDFreshnessConcurrentSourceChanges(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "pure-ftpd.conf")
	if err := os.WriteFile(conf, []byte("DontResolve yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(time.Hour)
	scans := 0
	fresh := newPureFTPDFreshness(ftpProc(t, ftpBoot, 0), func() (int, time.Time, bool) {
		scans++
		return 10, started, true
	}, func(int) (time.Time, bool) { return started, true }, time.Now, noFTPRecord)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if !fresh([]string{conf}) {
				t.Error("a confirmed server was rejected")
			}
		})
	}
	wg.Wait()
	if scans != 1 {
		t.Fatalf("concurrent entries caused %d scans, want 1", scans)
	}
	// Equality must fail closed: whole-second boot time cannot prove that
	// this process began after the source changed.
	if err := os.WriteFile(conf, []byte("DontResolve yes\nMaxClientsNumber 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []time.Time{started, started.Add(time.Second)} {
		if err := os.Chtimes(conf, changed, changed); err != nil {
			t.Fatal(err)
		}
		if fresh([]string{conf}) {
			t.Fatal("a remembered process cached approval across a source change")
		}
	}
	if scans != 1 {
		t.Fatalf("source changes caused %d scans, want 1", scans)
	}
}

// cPanel's update writes pure-ftpd's configuration again without restarting
// the server. The server still runs what it read at its start, so an
// unchanged rewrite keeps it trusted, also after CSM itself restarts. Any
// other content, or another server process, has to be proven again.
func TestPureFTPDFreshnessUnchangedRewrite(t *testing.T) {
	const original = "DontResolve yes\n"
	dir := t.TempDir()
	conf := filepath.Join(dir, "pure-ftpd.conf")
	record := filepath.Join(dir, "record.json")
	started := time.Now().Add(time.Hour)
	write := func(body string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(conf, at, at); err != nil {
			t.Fatal(err)
		}
	}
	daemon := func(proc *processctx.ProcReader, pid int, started time.Time, record string) func([]string) bool {
		return newPureFTPDFreshness(proc, func() (int, time.Time, bool) { return pid, started, true },
			func(int) (time.Time, bool) { return started, true }, time.Now, func() string { return record })
	}
	proc := ftpProc(t, ftpBoot, 0)
	later := started.Add(time.Hour)

	write(original, later)
	if daemon(proc, 10, started, record)([]string{conf}) {
		t.Fatal("a server never seen with this configuration was trusted")
	}
	write(original, started.Add(-time.Minute))
	fresh := daemon(proc, 10, started, record)
	if !fresh([]string{conf}) {
		t.Fatal("a server started after its configuration was rejected")
	}
	write(original, later)
	if !fresh([]string{conf}) {
		t.Fatal("rewriting the same configuration stopped FTP blocking")
	}
	restarted := daemon(proc, 10, started, record)
	if !restarted([]string{conf}) {
		t.Fatal("restarting CSM after an unchanged rewrite stopped FTP blocking")
	}

	// Another CSM process can read the same start up to a second apart.
	if !daemon(ftpProc(t, ftpBoot, 1), 10, started.Add(time.Second), record)([]string{conf}) {
		t.Fatal("a clock correction between two CSM runs stopped FTP blocking")
	}

	// A replacement can start with DNS enabled before the original file
	// returns. Even a quick reuse of its predecessor's pid needs new proof.
	write("DontResolve no\n", started.Add(10*time.Millisecond))
	replacement := daemon(proc, 10, started.Add(20*time.Millisecond), record)
	write(original, later)
	if replacement([]string{conf}) {
		t.Fatal("a replacement server inherited its predecessor's configuration")
	}

	write("DontResolve yes\nMaxClientsNumber 5\n", later)
	if fresh([]string{conf}) || restarted([]string{conf}) {
		t.Fatal("a configuration the server never read was trusted")
	}
	write(original, later)
	if !fresh([]string{conf}) || !restarted([]string{conf}) {
		t.Fatal("the configuration the server read was rejected once restored")
	}

	for name, other := range map[string]func([]string) bool{
		"another boot":               daemon(ftpProc(t, ftpOtherBoot, 0), 10, started, record),
		"unknown boot":               daemon(ftpProc(t, "", 0), 10, started, record),
		"another tick at one second": daemon(proc, 10, started.Add(time.Second), record),
		"another pid":                daemon(proc, 11, started, record),
		"another start":              daemon(proc, 10, started.Add(time.Minute), record),
		"no record":                  daemon(proc, 10, started, filepath.Join(dir, "missing.json")),
		"nowhere to remember":        daemon(proc, 10, started, ""),
	} {
		if other([]string{conf}) {
			t.Errorf("%s: a server not proven to have read the configuration was trusted", name)
		}
	}
	if err := os.WriteFile(record, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if daemon(proc, 10, started, record)([]string{conf}) {
		t.Fatal("a damaged record was trusted")
	}
}

func TestPureFTPDFreshnessKeepsOriginalSources(t *testing.T) {
	dir := t.TempDir()
	configs := []string{filepath.Join(dir, "first.conf"), filepath.Join(dir, "second.conf")}
	for _, conf := range configs {
		if err := os.WriteFile(conf, []byte("DontResolve yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	started := time.Now().Add(time.Hour)
	fresh := newPureFTPDFreshness(ftpProc(t, ftpBoot, 0), func() (int, time.Time, bool) { return 10, started, true },
		func(int) (time.Time, bool) { return started, true }, time.Now, noFTPRecord)
	if !fresh(configs) {
		t.Fatal("initial configuration rejected")
	}
	if fresh(configs[:1]) {
		t.Fatal("an older remaining source replaced the known configuration")
	}
	if !fresh(configs) {
		t.Fatal("original configuration lost")
	}
}

// A service and csm doctor can see different boot IDs for the same
// process. A remaining old source alone cannot prove what it read.
func TestPureFTPDConfigDifferentBootViews(t *testing.T) {
	dir := t.TempDir()
	configs := []string{filepath.Join(dir, "first.conf"), filepath.Join(dir, "second.conf")}
	for _, path := range configs {
		if err := os.WriteFile(path, []byte("DontResolve yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const tick = 10 * time.Millisecond
	started := time.Now().Add(time.Hour).Truncate(tick)
	saved, ok := platform.PureFTPDReadConfig(platform.PureFTPDRecord{}, ftpProc(t, ftpBoot, 0), 10, started, configs)
	if !ok || saved.SHA256 == "" {
		t.Fatal("daemon did not record the original configuration")
	}
	if err := os.Remove(configs[1]); err != nil {
		t.Fatal(err)
	}
	doctor := ftpProc(t, ftpOtherBoot, 1)
	got, ok := platform.PureFTPDReadConfig(saved, doctor, 10, started.Add(time.Second), configs[:1])
	if ok || got != saved {
		t.Fatal("doctor approved a different set of sources for the same process")
	}
	// A time namespace shifts the reported start ticks and btime in
	// opposite directions. It does not replace the running server.
	for _, tc := range []struct {
		id    string
		shift time.Duration
	}{
		{ftpOtherBoot, time.Minute},
		{ftpOtherBoot, time.Minute + tick/2},
		{"", time.Minute},
	} {
		shifted := ftpProcWithClock(t, tc.id, 0, tc.shift)
		if got, ok = platform.PureFTPDReadConfig(saved, shifted, 10, started, configs[:1]); ok || got != saved {
			t.Errorf("shift %v, boot ID %q: a different configuration was trusted", tc.shift, tc.id)
		}
	}
	// A replacement with the same pid but a later start tick has its own proof.
	got, ok = platform.PureFTPDReadConfig(saved, doctor, 10, started.Add(time.Second+tick), configs[:1])
	if !ok || got.StartOffset != saved.StartOffset+tick || got.SHA256 == saved.SHA256 {
		t.Fatal("a replacement server could not establish its own configuration")
	}
}

func TestPureFTPDFreshnessDisabledDuringScan(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "pure-ftpd.conf")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(conf, []byte("DontResolve "+value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("yes")
	started := time.Now().Add(time.Hour)
	fresh := newPureFTPDFreshness(ftpProc(t, ftpBoot, 0), func() (int, time.Time, bool) {
		write("no")
		return 10, started, true
	}, func(int) (time.Time, bool) { return started, true }, time.Now, noFTPRecord)
	if fresh([]string{conf}) {
		t.Fatal("a disabled setting was recorded during the scan")
	}
}

func TestPureFTPDFreshnessRetriesRecord(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "pure-ftpd.conf")
	if err := os.WriteFile(conf, []byte("DontResolve yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := &staticClock{t: time.Now()}
	started := clock.Now().Add(time.Hour)
	record := filepath.Join(dir, "state", "record.json")
	fresh := newPureFTPDFreshness(ftpProc(t, ftpBoot, 0), func() (int, time.Time, bool) { return 10, started, true },
		func(int) (time.Time, bool) { return started, true }, clock.Now, func() string { return record })
	if !fresh([]string{conf}) {
		t.Fatal("a temporary save failure rejected a fresh server")
	}
	if err := os.Mkdir(filepath.Dir(record), 0o700); err != nil {
		t.Fatal(err)
	}
	later := started.Add(time.Minute)
	if err := os.Chtimes(conf, later, later); err != nil {
		t.Fatal(err)
	}
	clock.advance(pureFTPDRescanEvery)
	if !fresh([]string{conf}) {
		t.Fatal("lost proof after an unchanged rewrite")
	}
	// Doctor reads the saved proof with its own view of the boot time.
	saved := platform.LoadPureFTPDRecord(record)
	got, ok := platform.PureFTPDReadConfig(saved, ftpProc(t, ftpBoot, -1), 10, started.Add(-time.Second), []string{conf})
	if !ok || got != saved {
		t.Fatal("doctor could not confirm the saved configuration after recovery")
	}
}
