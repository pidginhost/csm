package checks

import (
	"errors"
	"testing"
	"time"
)

func TestEximAcceptsJunkHelo(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		err       error
		want      bool
	}{
		{"default", "helo_accept_junk_hosts = \nhelo_allow_chars = \n", nil, false},
		{"underscore allowed", "helo_accept_junk_hosts =\nhelo_allow_chars = _\n", nil, false},
		{"all hosts", "helo_accept_junk_hosts = *\nhelo_allow_chars = \n", nil, true},
		{"parentheses allowed", "helo_accept_junk_hosts = \nhelo_allow_chars = _()\n", nil, true},
		{"option missing", "helo_accept_junk_hosts = \n", nil, true},
		{"unreadable", "", errors.New("exit status 1"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs := 0
			withMockCmd(t, &mockCmd{run: func(name string, args ...string) ([]byte, error) {
				if name != "exim" || len(args) == 0 || args[0] != "-bP" {
					t.Errorf("ran %s %v", name, args)
				}
				runs++
				return []byte(tc.out), tc.err
			}})
			eximGreeting.read = time.Time{}
			t.Cleanup(func() { eximGreeting.read = time.Time{} })
			for range 3 {
				if got := EximAcceptsJunkHelo(); got != tc.want {
					t.Errorf("accepts = %v, want %v", got, tc.want)
				}
			}
			if runs != 1 {
				t.Errorf("ran exim %d times for three lines, want once", runs)
			}
		})
	}
}
