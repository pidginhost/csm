package yara

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUnitLineReadsLikeSystemd(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		want          []string
	}{
		{"plain", "a\nb", []string{"a", "b"}},
		{"windows line ends", "a\\\r\nb\r\nc", []string{"a b", "c"}},
		{"bare carriage return", "a\rb", []string{"a", "b"}},
		{"continued", "a\\\nb\\\nc\nd", []string{"a b c", "d"}},
		{"escaped backslash", "a\\\\\nb", []string{`a\\`, "b"}},
		{"comment inside", "a\\\n # note\n;x\\\nb\nc", []string{"a b", "c"}},
		{"commented directive does not continue", "#ExecStart=a\\\nb", []string{`#ExecStart=a\`, "b"}},
		{"open at the end", "a\\\n", []string{`a\`}},
		{"comment at the end", "a\\\n# b", []string{"a # b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for rest := []byte(tc.content); len(rest) > 0; {
				var line string
				line, rest = unitLine(rest)
				got = append(got, line)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("lines = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUnitWords(t *testing.T) {
	for command, want := range map[string][]string{
		`-@/bin/a  b "c d" 'e"f'g ""`: {"/bin/a", "b", "c d", `e"fg`, ""},
		`/bin/a b\ c \"d`:             {"/bin/a", `b\ c`, `\"d`},
		`/bin/a "open`:                {"/bin/a", "open"},
	} {
		if got := unitWords(command); !slices.Equal(got, want) {
			t.Errorf("unitWords(%q) = %q, want %q", command, got, want)
		}
	}
}

func TestMatchRefutedOnlyJudgesUnitRules(t *testing.T) {
	clean := []byte("[Service]\nExecStart=/usr/bin/app --socket=/tmp/app.sock\n")
	for rule, want := range map[string]bool{
		"backdoor_systemd_service":           true,
		"backdoor_systemd_service_malicious": true,
		"webshell_generic":                   false,
	} {
		if got := MatchRefuted(rule, clean); got != want {
			t.Errorf("MatchRefuted(%s) = %t, want %t", rule, got, want)
		}
	}
}

// A hostile file must not buy more than linear work.
func TestSuspiciousUnitStaysLinear(t *testing.T) {
	for name, content := range map[string]string{
		"directives on one line": strings.Repeat("ExecStart=/usr/bin/app --log-file=/tmp/a ", 8_000),
		"continued directives":   strings.Repeat("ExecStart=\\\n", 20_000),
		"continued comments":     "ExecStart=/usr/bin/app \\\n" + strings.Repeat("#\n", 100_000),
		"lines":                  strings.Repeat("ExecStart=/usr/bin/app --socket=/tmp/a\n", 8_000),
		"sockets":                "ExecStart=nc " + strings.Repeat("-U /a ", 40_000),
		"logs":                   "ExecStart=/usr/bin/app " + strings.Repeat("--log /tmp/a.log ", 20_000),
		"locks":                  "ExecStart=/usr/bin/flock /tmp/a.lock " + strings.Repeat("a ", 100_000),
		"locks before":           "ExecStartPre=/usr/bin/flock " + strings.Repeat("- ", 100_000) + "/tmp/a",
		"scripts":                "ExecStartPre=/bin/sh -c '" + strings.Repeat("sh - /tmp ", 20_000) + "/tmp/'",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			suspiciousUnit([]byte(content))
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("judging %d bytes took %s", len(content), took)
			}
		})
	}
}

func FuzzSuspiciousUnit(f *testing.F) {
	for _, seed := range []string{
		"[Service]\nExecStart=/tmp/x\n",
		"ExecStart=/bin/sh -c 'nc -U /run/a | sh'\\\n#\n",
		"ExecStartPre=/bin/true ; \"/tmp/ x\"\r\nExecStart=flock -w",
		"ExecStart=/usr/bin/flock -n /tmp/a.lock true",
		"ExecStart=\\",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		before := string(content)
		verdict := suspiciousUnit(content)
		if string(content) != before {
			t.Fatal("content was changed")
		}
		// A temporary program added to a unit is always seen.
		if !suspiciousUnit([]byte("ExecStart=/tmp/x\n" + before)) {
			t.Fatal("temporary program was missed")
		}
		if verdict && !strings.Contains(before, "Exec") {
			t.Fatal("reported a file without a command")
		}
	})
}
