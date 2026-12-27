package yara

import (
	"bytes"
	"testing"
)

func FuzzUnitCommand(f *testing.F) {
	for _, command := range []string{
		`"/tm"p/x`, `"\x2ftmp\x2fx"`, `/\164mp/x`, `/\u0074m\U00000070/x`, `'/\\tmp/x'`, `exec\scurl`, `\777\Uffffffff\`,
	} {
		f.Add([]byte(command))
	}
	f.Fuzz(func(t *testing.T, command []byte) {
		plain := unquoted(command)
		if bytes.ContainsAny(plain, `"'\`) {
			t.Errorf("unquoted(%q) = %q keeps a quote or a backslash", command, plain)
		}
		if bytes.ContainsAny(command, "\r\n\x00") {
			return
		}
		// Neither reading may hide what the other shows.
		want := unitSuspect.Match(command) || unitSuspect.Match(plain)
		if got := suspiciousUnit([]byte("ExecStart=/x " + string(command) + "\n")); got != want {
			t.Errorf("suspiciousUnit(%q) = %t, want %t", command, got, want)
		}
	})
}

func FuzzBrowserPostsLogin(f *testing.F) {
	f.Add([]byte(`<form action="/login"><input type=password></form>`))
	f.Add([]byte(`<form method=post><input name=pwd form=x></form>`))
	f.Add([]byte(`<!--<form method=post>--><input type=password>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		original := bytes.Clone(data)
		if browserPostsLogin(data) {
			lower := bytes.ToLower(data)
			if !bytes.Contains(lower, []byte("<form")) || !bytes.Contains(lower, []byte("</form")) {
				t.Error("accepted a login without a complete form")
			}
		}
		if !bytes.Equal(data, original) {
			t.Error("changed content shared with the other rules")
		}
	})
}
