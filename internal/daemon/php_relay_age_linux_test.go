package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRelayRecoveryKeepsNewestHeaders(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for i := range 4 {
		path := filepath.Join(dir, fmt.Sprintf("id%d-H", i))
		at := now.Add(time.Duration(i) * time.Minute)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	_, truncated := runRecoveryScan(dir, 2, func(path string) { got = append(got, filepath.Base(path)) })
	if !truncated || fmt.Sprint(got) != "[id2-H id3-H]" {
		t.Errorf("recovered %v truncated=%t", got, truncated)
	}
}

func TestRelayRewritesInsideIndexLifetime(t *testing.T) {
	p, findings := fanoutPipeline(t, "example.com")
	p.msgIndex = newMsgIDIndex(nil, 1000)
	dir := t.TempDir()
	now := time.Now()
	for i := range 40 {
		f := filepath.Join(dir, fmt.Sprintf("1msg%02d-H", i))
		data := fmt.Sprintf("id-H\nu 1 1\n<u@example.com>\n%d 1\n-local\n1\nr%d@example.net\n\n132  X-PHP-Script: example.com/news.php\n", now.Add(-2*time.Hour).Unix(), i)
		if err := os.WriteFile(f, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		p.onFileAt(f, now)
	}
	if len(*findings) != 0 {
		t.Errorf("rewritten queue raised %d findings", len(*findings))
	}
	if n := p.eng.scripts.getOrCreate("example.com:/news.php").volumeCount(now.Add(-time.Hour)); n != 0 {
		t.Errorf("%d stale messages charged to the current hour", n)
	}
}

func TestRelayRewritesDoNotDisplaceNewerMail(t *testing.T) {
	p, _ := fanoutPipeline(t, "example.com")
	p.msgIndex = newMsgIDIndex(nil, 1000)
	dir := t.TempDir()
	now := time.Now()
	s := p.eng.scripts.getOrCreate("example.com:/news.php")
	s.maxEvents = 2
	for i, age := range []time.Duration{time.Minute, 2 * time.Hour, 2 * time.Minute, 3 * time.Hour} {
		f := filepath.Join(dir, fmt.Sprintf("1msg%02d-H", i))
		data := fmt.Sprintf("id-H\nu 1 1\n<u@example.com>\n%d 1\n-local\n1\nr%d@example.net\n\n132  X-PHP-Script: example.com/news.php\n", now.Add(-age).Unix(), i)
		if err := os.WriteFile(f, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		p.onFileAt(f, now)
	}
	if got := s.volumeCount(now.Add(-time.Hour)); got != 2 {
		t.Errorf("rewritten headers displaced recent events, retained %d of 2", got)
	}
}

func TestRelayLateEventsPreserveCurrentDiversity(t *testing.T) {
	now := time.Now()
	since := now.Add(-time.Hour)
	window := newPerIPWindow(2)
	var recipients recipientTracker
	s := newScriptState()
	s.maxActiveMsgs = 2
	for i, age := range []time.Duration{time.Minute, 2 * time.Minute, 2 * time.Hour} {
		at := now.Add(-age)
		id := fmt.Sprint(i)
		window.append("192.0.2.1", id, at)
		recipients.record([]string{id + "@example.com"}, at, 2, nil)
		s.recordActive(id, at)
	}
	if n := window.distinctScriptsSince("192.0.2.1", since); n != 2 {
		t.Errorf("only %d recent scripts", n)
	}
	if n, known := recipients.distinctSince(since); n != 2 || !known {
		t.Errorf("recent recipients: %d known=%t", n, known)
	}
	if ids, capped := s.snapshotActiveMsgs(); !capped || len(ids) != 2 || s.activeMsgs["0"].IsZero() || s.activeMsgs["1"].IsZero() {
		t.Errorf("retained active ids %v capped=%t", ids, capped)
	}
}
