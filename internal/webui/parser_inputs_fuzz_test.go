package webui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzModSecDetailField(f *testing.F) {
	f.Add("942100", "Hostname: site.example\nRaw: [client 192.0.2.1] Rule: 1")
	f.Add("", "\nRule: 7")
	f.Add("1\r", "Rule: ")
	f.Add("a\nb", "")
	f.Fuzz(func(t *testing.T, rule, rest string) {
		if got := extractDetailField(rest, "Rule: "); strings.Contains(got, "\n") || got != "" && !strings.Contains(rest, "Rule: "+got) {
			t.Fatalf("field %q from %q", got, rest)
		}
		// Request text follows the fields, so it must not replace one.
		if rule, _, _ = strings.Cut(rule, "\n"); extractDetailField("Rule: "+rule+"\n"+rest, "Rule: ") != rule {
			t.Fatalf("%q changed the rule %q", rest, rule)
		}
	})
}

func FuzzScriptKey(f *testing.F) {
	f.Add("site.example:/index.php", "site.example")
	f.Add("[2001:db8::1]:8080:/a:/b", "[2001:db8::1]:8080")
	f.Add("site.example", "")
	f.Add(":/", ":")
	f.Add("", "/")
	f.Fuzz(func(t *testing.T, key, host string) {
		site, script := splitScriptKey(key)
		if site == "" && script == key {
			return
		}
		if site+":"+script != key || !strings.HasPrefix(script, "/") {
			t.Fatalf("%q split into %q and %q", key, site, script)
		}
		if strings.Contains(host, ":/") {
			return
		}
		if gotHost, gotScript := splitScriptKey(host + ":" + script); gotHost != host || gotScript != script {
			t.Fatalf("host %q and script %q came back as %q and %q", host, script, gotHost, gotScript)
		}
	})
}

func FuzzPHPWorkerCount(f *testing.F) {
	f.Add([]byte("lsphp\x00/home/alice/index.php"), "lsphp")
	f.Add([]byte("php-fpm: pool site_example\x00\x00"), "x\nUid:\t0")
	f.Add([]byte("php-fpm: master process (lsphp)"), "php-fpm")
	f.Add([]byte("vim\x00php.ini"), "")
	f.Add([]byte{}, "")
	f.Fuzz(func(t *testing.T, cmdline []byte, name string) {
		root := t.TempDir()
		write := func(pid, file, text string) {
			dir := filepath.Join(root, pid)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// The kernel escapes a line break in a process name. The users have no
		// name on this host.
		name = strings.ReplaceAll(name, "\n", `\n`)
		status := "Name:\t%s\nUid:\t%d\t0\t0\t0\n"
		write("10", "cmdline", string(cmdline))
		write("10", "status", fmt.Sprintf(status, name, 4000000001))
		write("11", "cmdline", "php-fpm: pool other")
		write("11", "status", fmt.Sprintf(status, name, 4000000002))
		write("12", "cmdline", "lsphp") // It ended before its status was read.
		counts := countPHPWorkers(root, "/etc/passwd")
		own := counts["4000000001"]
		if own > 1 || counts["4000000002"] != 1 || counts["unknown"] != 1 || len(counts) != 2+own {
			t.Fatalf("workers %v", counts)
		}
		if own == 1 && !strings.Contains(string(cmdline), "php") {
			t.Fatalf("%q counted as a PHP worker", cmdline)
		}
	})
}
