package checks

import "testing"

func TestEximGreetingRequiresCompleteSettings(t *testing.T) {
	for _, settings := range []string{
		"helo_accept_junk_hosts\nhelo_allow_chars =\n",
		"helo_accept_junk_hosts =\nhelo_allow_chars\n",
		"helo_accept_junk_hosts = *\nhelo_accept_junk_hosts =\nhelo_allow_chars =\n",
	} {
		if eximRefusesParentheses(settings) {
			t.Errorf("inconclusive settings treated as strict: %q", settings)
		}
	}
}
