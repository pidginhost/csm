package checks

import (
	"strings"
	"sync"
	"time"
)

// eximGreetingTTL is how long the greeting policy is reused. Any client can
// make its log lines ask for it.
const eximGreetingTTL = 10 * time.Minute

var eximGreeting struct {
	mu    sync.Mutex
	read  time.Time
	loose bool
}

// EximAcceptsJunkHelo reports whether the local Exim may log a greeting that
// contains parentheses, which can imitate the client address logged after it.
// It reports true when the configuration cannot be read.
func EximAcceptsJunkHelo() bool {
	eximGreeting.mu.Lock()
	defer eximGreeting.mu.Unlock()
	if !eximGreeting.read.IsZero() && time.Since(eximGreeting.read) < eximGreetingTTL {
		return eximGreeting.loose
	}
	out, err := auditRunCmd("exim", "-bP", "helo_accept_junk_hosts", "helo_allow_chars")
	eximGreeting.loose = err != nil || !eximRefusesParentheses(string(out))
	eximGreeting.read = time.Now()
	return eximGreeting.loose
}

func eximRefusesParentheses(settings string) bool {
	hosts, chars := false, false
	for line := range strings.Lines(settings) {
		name, value, ok := strings.Cut(line, "=")
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(name) {
		case "helo_accept_junk_hosts":
			if !ok || hosts || value != "" {
				return false
			}
			hosts = true
		case "helo_allow_chars":
			if !ok || chars || strings.ContainsAny(value, "()") {
				return false
			}
			chars = true
		}
	}
	return hosts && chars
}
