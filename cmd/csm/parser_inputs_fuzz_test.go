package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/stalwartlog"
)

// writeFuzzFile puts one input in a file, for parsers that open their own.
func writeFuzzFile(t *testing.T, name, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func FuzzProcProcessTables(f *testing.F) {
	const worker = `/system.slice/system-csm\x2dyara\x2dworker.slice/csm-yara-worker-1.service`
	f.Add("proc /proc proc rw 0 0\n/dev/sda1 /home/alice/a\\040b ext4 rw 0 0\n")
	f.Add("0::" + worker + "\n")
	f.Add("4:memory:" + worker + "\n0::/user.slice\n")
	f.Add("broken")
	f.Add("")
	f.Fuzz(func(t *testing.T, table string) {
		const target = "/run/csm/events"
		mounted, err := mountsContain(writeFuzzFile(t, "mounts", table), target)
		if mounted && (err != nil || !strings.Contains(table, target)) {
			t.Fatalf("found a mount that is not in the table, error %v", err)
		}
		// Mounts of the account cannot hide one next to them.
		for _, whole := range []string{"none " + target + " tmpfs\n" + table, table + "\nnone " + target + " tmpfs"} {
			if found, err := mountsContain(writeFuzzFile(t, "mounts", whole), target); err == nil && !found {
				t.Fatalf("missed the mount in %q", whole)
			}
		}

		if isCSMWorkerProcess(filepath.Dir(writeFuzzFile(t, "cgroup", table))) && !strings.Contains(table, `/system.slice/system-csm\x2d`) {
			t.Fatalf("worker without a worker unit: %q", table)
		}
		// The systemd hierarchy names the unit, whatever follows it.
		own := "1:name=systemd:/user.slice/user-1000.slice\n" + table
		if isCSMWorkerProcess(filepath.Dir(writeFuzzFile(t, "cgroup", own))) {
			t.Fatalf("a user process passed as a worker: %q", own)
		}
	})
}

func FuzzForensicWPConfig(f *testing.F) {
	f.Add("<?php\ndefine('DB_NAME', 'alice_wp');\n$table_prefix = 'wp_';\n")
	f.Add("<?php\ndefine( \"DB_NAME\" , \"a`b\" );\n$table_prefix=\"x' OR '1\";\n")
	f.Add("<?php define('DB_NAME', '")
	f.Add("")
	f.Fuzz(func(t *testing.T, config string) {
		schema, prefix, err := checks.WPConfigDatabase(writeFuzzFile(t, "wp-config.php", config))
		if err != nil && schema+prefix != "" {
			t.Fatalf("read %q and %q with %v from %q", schema, prefix, err, config)
		}
		// PHP keeps the first name; the prefix may change until WordPress loads.
		config = "<?php define('DB_NAME', 'alice_wp'); $table_prefix = 'kit_'; require ABSPATH . 'wp-settings.php'; ?>" + config
		if schema, prefix, err = checks.WPConfigDatabase(writeFuzzFile(t, "wp-config.php", config)); err == nil && (schema != "alice_wp" || prefix != "kit_") {
			t.Fatalf("read %q and %q from %q", schema, prefix, config)
		}
	})
}

func FuzzStalwartLogEvents(f *testing.F) {
	const failed = `2026-11-11T10:01:00Z INFO Authentication failed (auth.failed) listenerId = "smtp", remoteIp = 203.0.113.11, accountName = "a@site.example"`
	f.Add(failed + "\n")
	f.Add(failed[:len(failed)-1] + "\n")
	f.Add(`2026-11-11T10:01:00Z INFO x (smtp.ehlo) domain = "(auth.failed) x"` + "\n")
	f.Add(strings.Repeat("a", 64*1024) + failed)
	f.Add("(auth.failed)")
	f.Add("")
	f.Fuzz(func(t *testing.T, log string) {
		const last = "2026-11-12T10:01:00Z INFO Training started (spam.train-started)"
		names := []string{"auth.failed", "spam.train-started"}
		path := writeFuzzFile(t, "stalwart.log", log+"\n"+last)
		var events []stalwartlog.Event
		if err := scanLogEvents(path, names, func(ev stalwartlog.Event, _ bool) bool {
			if !slices.Contains(names, ev.Name) || !strings.Contains(log+last, "("+ev.Name+")") {
				t.Fatalf("event %q is not in the log", ev.Name)
			}
			events = append(events, ev)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		// Earlier client text cannot hide the newest event.
		if len(events) == 0 || events[len(events)-1].Name != "spam.train-started" || events[len(events)-1].Time.Day() != 12 {
			t.Fatalf("the last event is missing from %d events", len(events))
		}
		calls := 0
		if err := scanLogEvents(path, names, func(stalwartlog.Event, bool) bool { calls++; return false }); err != nil || calls != 1 {
			t.Fatalf("%d events after a stop, error %v", calls, err)
		}
	})
}
