package daemon

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestForwarderWatcherRetriesUndeliveredChange(t *testing.T) {
	db := withMailboxStore(t)
	if err := db.SetMetaString("email:fwd_last_refresh", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	withValiasesDir(t, dir)
	const domain = "example.com"
	path := filepath.Join(dir, domain)
	if err := os.WriteFile(path, []byte("info: user@example.net\n"), 0600); err != nil {
		t.Fatal(err)
	}
	alerts := make(chan alert.Finding, 1)
	alerts <- alert.Finding{}
	fw := &ForwarderWatcher{alertCh: alerts}
	fw.handleFileChange(domain)
	<-alerts
	if _, ok := db.GetForwarderHash("valiases:" + domain); ok {
		t.Error("dropped finding consumed the scheduled audit's first observation")
	}
	fw.handleFileChange(domain)
	if len(alerts) != 1 {
		t.Fatal("retry lost the external destination")
	}
	if f := <-alerts; f.Check != "email_suspicious_forwarder" || f.FilePath != path {
		t.Errorf("missing forwarder identity: %+v", f)
	}
}

func TestForwarderWatcherHandlesPublishedFile(t *testing.T) {
	withMailboxStore(t)
	dir := t.TempDir()
	withValiasesDir(t, dir)
	alerts := make(chan alert.Finding, 4)
	fw, err := NewForwarderWatcher(alerts, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fw.inotifyFd) }()
	tmp, path := filepath.Join(dir, ".new"), filepath.Join(dir, "example.com")
	if err := os.WriteFile(tmp, []byte("info: /dev/null, |example, user@example.net\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	fw.readEvents(make([]byte, 4096))
	if len(alerts) != 2 {
		t.Fatalf("want only pipe and discard on first sight, got %d findings", len(alerts))
	}
	for _, check := range []string{"email_suspicious_forwarder", "email_pipe_forwarder"} {
		if f := <-alerts; f.Check != check || f.FilePath != path {
			t.Errorf("missing %s identity: %+v", check, f)
		}
	}
}

// known_forwarders is safe to hot reload, so an edit reaches the running
// watcher in both directions.
func TestForwarderWatcherUsesReloadedKnownForwarders(t *testing.T) {
	previous := config.Active()
	t.Cleanup(func() { config.SetActive(previous) })
	dir := t.TempDir()
	withValiasesDir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "example.com"), []byte("info: partner@example.net\n"), 0600); err != nil {
		t.Fatal(err)
	}
	startup, reloaded := &config.Config{}, &config.Config{}
	reloaded.EmailProtection.KnownForwarders = []string{"info@example.com: partner@example.net"}
	config.SetActive(startup)
	d := New(startup, nil, nil, "")
	d.startForwarderWatcher()
	if d.forwarderWatcher == nil {
		t.Fatal("watcher did not start")
	}
	// Stop its own reader: the file is handled directly below.
	close(d.stopCh)
	d.wg.Wait()

	for _, step := range []struct {
		name string
		cfg  *config.Config
		want int
	}{{"startup", startup, 1}, {"added", reloaded, 0}, {"removed", startup, 1}} {
		config.SetActive(step.cfg)
		for len(d.alertCh) > 0 {
			<-d.alertCh
		}
		d.forwarderWatcher.handleFileChange("example.com")
		if got := len(d.alertCh); got != step.want {
			t.Errorf("%s: %d findings, want %d", step.name, got, step.want)
		}
	}
}

// Events lost to a full kernel queue name no file, so every file is checked
// again. Files that did not change stay quiet.
func TestForwarderWatcherRescansAfterOverflow(t *testing.T) {
	db := withMailboxStore(t)
	if err := db.SetMetaString("email:fwd_last_refresh", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	withValiasesDir(t, dir)
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	alerts := make(chan alert.Finding, 8)
	fw := &ForwarderWatcher{alertCh: alerts}
	write("unchanged.example", "info: user@example.net\n")
	write("changed.example", "info: user@example.net\n")
	fw.handleFileChange("unchanged.example")
	fw.handleFileChange("changed.example")
	for len(alerts) > 0 {
		<-alerts
	}
	write("changed.example", "info: |/tmp/collect\n")
	write(".hidden", "info: |/tmp/collect\n")

	marker := make([]byte, 2*unix.SizeofInotifyEvent)
	for offset := 0; offset < len(marker); offset += unix.SizeofInotifyEvent {
		binary.NativeEndian.PutUint32(marker[offset+4:], unix.IN_Q_OVERFLOW)
	}
	fw.initQueueHealth()
	for range 2 {
		fw.processEvents(marker)
	}
	if len(alerts) != 1 {
		t.Fatalf("%d findings, want the changed file once", len(alerts))
	}
	if f := <-alerts; f.Check != "email_pipe_forwarder" || f.Domain != "changed.example" {
		t.Fatalf("finding %+v", f)
	}
}
