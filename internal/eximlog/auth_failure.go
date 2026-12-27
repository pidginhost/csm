package eximlog

import (
	"regexp"
	"slices"
	"strings"
)

// Only the record prefix can establish a failure. Searching the whole line
// would accept an authenticator marker in HELO, a subject or an SMTP command.
var authFailurePrefix = regexp.MustCompile(`^(?:\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: [+-]\d{4})?(?: \[\d+\])? )?([A-Za-z0-9_]+) authenticator failed for `)

type AuthFailureRecord struct {
	Authenticator string
	ClientIP      string
	Code          string
	Account       string
	// HiddenPeers lists the addresses the client may have when its greeting
	// imitates Exim's own record and no connection settles which is real.
	// ClientIP is then empty.
	HiddenPeers string
}

// AuthFailure reads one Exim authentication failure. Missing or unreadable
// reply codes remain empty; callers must not treat them as credential checks.
func AuthFailure(line string) AuthFailureRecord {
	match := authFailurePrefix.FindStringSubmatchIndex(line)
	if match == nil {
		return AuthFailureRecord{}
	}
	ip, details, hidden := hostAndIdentClient(line[match[1]:])
	out := AuthFailureRecord{Authenticator: line[match[2]:match[3]], ClientIP: ip}
	var ips []string
	for _, p := range hidden {
		if !slices.Contains(ips, p.ip) {
			ips = append(ips, p.ip)
		}
	}
	if len(ips) > 10 {
		// The client can add addresses without end. Its own is the last one
		// after a greeting and the first one before a login name.
		ips = append([]string{ips[0], "..."}, ips[len(ips)-9:]...)
	}
	out.HiddenPeers = strings.Join(ips, ", ")
	// The attempted identity follows the reply, never the greeting. Preserve
	// its complete spelling so a delimiter in the name cannot alias trust.
	if _, account, ok := strings.Cut(details, " (set_id="); ok {
		if account, ok = strings.CutSuffix(account, ")"); ok {
			out.Account = account
		}
	}
	if len(details) < 4 || details[3] != ' ' {
		return out
	}
	for i := 0; i < 3; i++ {
		if details[i] < '0' || details[i] > '9' {
			return out
		}
	}
	out.Code = details[:3]
	return out
}
