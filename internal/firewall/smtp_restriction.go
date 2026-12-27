package firewall

import (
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

// parseSMTPRestriction reads CSM's own installation baseline. The output
// chain emits one contiguous group per port: the same UIDs, root first,
// followed by a drop. A partial group or a union of different groups cannot
// describe the single policy reported by the API.
func parseSMTPRestriction(listing string) *SMTPRestriction {
	_, chain, _ := strings.Cut(listing, "\n\tchain output {\n")
	chain, _, closed := strings.Cut(chain, "\n\t}")
	hook, chain, _ := strings.Cut(chain, "\n")
	if !closed || !strings.HasPrefix(strings.TrimSpace(hook), "type filter hook output ") {
		return nil
	}
	r := SMTPRestriction{IPv6: true}
	seen := make(map[int]bool)
	var port int
	var users []uint32
	finished := false
	for line := range strings.Lines(chain) {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "tcp" || fields[1] != "dport" {
			if port != 0 {
				return nil
			}
			if len(r.Ports) > 0 {
				finished = true
				continue
			}
			switch {
			case line == "meta nfproto ipv6 accept":
				r.IPv6 = false
			case line == "ct state established,related accept",
				strings.HasPrefix(line, `oifname "lo" `):
			default:
				// Protocol allows before SMTP cannot match TCP.
				if !nonTCPProtocolAllow(fields) {
					return nil
				}
			}
			continue
		}
		p, err := strconv.ParseUint(fields[2], 10, 16)
		if err != nil || p == 0 || finished || port != 0 && port != int(p) {
			return nil
		}
		port = int(p)
		switch {
		case len(fields) == 7 && fields[3] == "meta" && fields[4] == "skuid" && fields[6] == "accept":
			uid, err := strconv.ParseUint(fields[5], 10, 32)
			if err != nil {
				return nil
			}
			users = append(users, uint32(uid))
		case len(fields) == 4 && fields[3] == "drop":
			if len(users) == 0 || users[0] != 0 || r.UIDs != nil && !slices.Equal(users, r.UIDs) {
				return nil
			}
			if r.UIDs == nil {
				r.UIDs = users
			}
			if !seen[port] {
				seen[port] = true
				r.Ports = append(r.Ports, port)
			}
			port, users = 0, nil
		default:
			return nil
		}
	}
	if len(r.Ports) == 0 || port != 0 {
		return nil
	}
	return &r
}

func nonTCPProtocolAllow(fields []string) bool {
	if len(fields) < 4 || fields[len(fields)-1] != "accept" {
		return false
	}
	for i, word := range fields[:len(fields)-1] {
		if word == "l4proto" || word == "protocol" || word == "nexthdr" {
			for name, proto := range allowedProtocols {
				if fields[i+1] == name || fields[i+1] == strconv.Itoa(int(proto.number)) {
					return true
				}
			}
		}
	}
	return false
}
