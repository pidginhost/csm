package firewall

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// SMTPRestriction is the smtp_block policy the kernel enforces: the
// restricted ports, the users still allowed to open them, and whether IPv6
// is covered as well as IPv4.
type SMTPRestriction struct {
	Ports []int
	UIDs  []uint32
	IPv6  bool
}

var (
	smtpAcceptRule = regexp.MustCompile(`^tcp dport ([0-9]+) meta skuid ([0-9]+) accept$`)
	smtpDropRule   = regexp.MustCompile(`^tcp dport ([0-9]+) drop$`)
)

// parseSMTPRestriction reads the restriction from an nft listing of CSM's
// table, or returns nil when its output chain restricts no port that way.
func parseSMTPRestriction(listing string) *SMTPRestriction {
	_, chain, _ := strings.Cut(listing, "\n\tchain output {\n")
	chain, _, _ = strings.Cut(chain, "\n\t}")
	r := SMTPRestriction{IPv6: true}
	for line := range strings.Lines(chain) {
		line = strings.TrimSpace(line)
		if line == "meta nfproto ipv6 accept" && len(r.Ports) == 0 {
			r.IPv6 = false
		}
		if m := smtpAcceptRule.FindStringSubmatch(line); m != nil {
			if uid, err := strconv.ParseUint(m[2], 10, 32); err == nil && !slices.Contains(r.UIDs, uint32(uid)) {
				r.UIDs = append(r.UIDs, uint32(uid))
			}
		}
		if m := smtpDropRule.FindStringSubmatch(line); m != nil {
			if port, err := strconv.Atoi(m[1]); err == nil && !slices.Contains(r.Ports, port) {
				r.Ports = append(r.Ports, port)
			}
		}
	}
	if len(r.Ports) == 0 {
		return nil
	}
	return &r
}
