package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// setFTPServerFresh fixes whether the running pure-ftpd started after its
// configuration last changed.
func setFTPServerFresh(t *testing.T, fresh bool) {
	t.Helper()
	old := pureFTPDServerFresh
	pureFTPDServerFresh = func([]string) bool { return fresh }
	t.Cleanup(func() { pureFTPDServerFresh = old })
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
	fresh := newPureFTPDFreshness(func() (int, time.Time, bool) {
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
	fresh := newPureFTPDFreshness(func() (int, time.Time, bool) {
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
	fresh := newPureFTPDFreshness(func() (int, time.Time, bool) { return 10, started, true },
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
	fresh := newPureFTPDFreshness(func() (int, time.Time, bool) {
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
	daemon := func(pid int, started time.Time, record string) func([]string) bool {
		return newPureFTPDFreshness(func() (int, time.Time, bool) { return pid, started, true },
			func(int) (time.Time, bool) { return started, true }, time.Now, func() string { return record })
	}
	later := started.Add(time.Hour)

	write(original, later)
	if daemon(10, started, record)([]string{conf}) {
		t.Fatal("a server never seen with this configuration was trusted")
	}
	write(original, started.Add(-time.Minute))
	fresh := daemon(10, started, record)
	if !fresh([]string{conf}) {
		t.Fatal("a server started after its configuration was rejected")
	}
	write(original, later)
	if !fresh([]string{conf}) {
		t.Fatal("rewriting the same configuration stopped FTP blocking")
	}
	restarted := daemon(10, started, record)
	if !restarted([]string{conf}) {
		t.Fatal("restarting CSM after an unchanged rewrite stopped FTP blocking")
	}

	// Another CSM process can read the same start up to a second apart.
	if !daemon(10, started.Add(time.Second), record)([]string{conf}) {
		t.Fatal("a clock correction between two CSM runs stopped FTP blocking")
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
		"another pid":         daemon(11, started, record),
		"another start":       daemon(10, started.Add(time.Minute), record),
		"no record":           daemon(10, started, filepath.Join(dir, "missing.json")),
		"nowhere to remember": daemon(10, started, ""),
	} {
		if other([]string{conf}) {
			t.Errorf("%s: a server not proven to have read the configuration was trusted", name)
		}
	}
	if err := os.WriteFile(record, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if daemon(10, started, record)([]string{conf}) {
		t.Fatal("a damaged record was trusted")
	}
}
