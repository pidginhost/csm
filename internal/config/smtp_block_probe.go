package config

import (
	"fmt"
	"net"
	"os/user"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/netutil"
)

// maxSMTPBlockNames bounds how many users one smtp_block report names.
const maxSMTPBlockNames = 10

// Test hooks for the user database.
var (
	smtpAllowedUIDs = firewall.SMTPAllowedUIDs
	lookupUID       = user.LookupId
)

// SMTPBlockedUsers names the users with a mail connection open right now that
// fw's smtp_block refuses as a new one. fw is the effective configuration.
func SMTPBlockedUsers(fw *firewall.FirewallConfig) []string {
	if fw == nil || !fw.Enabled || !fw.SMTPRestricted() {
		return nil
	}
	uids := make(map[uint32]bool)
	for _, s := range append(readTCPTable("tcp"), readTCPTable("tcp6")...) {
		peer := s.remote.Addr()
		if s.inbound || peer.Is6() && !fw.IPv6 || !containsPort(fw.SMTPPorts, int(s.remote.Port())) {
			continue
		}
		if local, _ := netutil.IsHostLocal(net.IP(peer.AsSlice())); !local {
			uids[s.uid] = true
		}
	}
	if len(uids) == 0 {
		return nil
	}
	for _, uid := range smtpAllowedUIDs(fw.SMTPAllowUsers) {
		delete(uids, uid)
	}
	var names []string
	for uid := range uids {
		id := strconv.FormatUint(uint64(uid), 10)
		name := "uid " + id
		if u, err := lookupUID(id); err == nil {
			name = u.Username
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// SMTPBlockMessage says which users' direct mail smtp_block refuses.
func SMTPBlockMessage(names []string) string {
	list := strings.Join(names[:min(len(names), maxSMTPBlockNames)], ", ")
	if more := len(names) - maxSMTPBlockNames; more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return "smtp_block refuses direct outgoing mail from: " + list +
		". List a user in smtp_allow_users only if it is a mail service; websites can send through the local mail server."
}

// probeSMTPBlock reports the accounts smtp_block would cut off, so the
// operator sees them before the firewall applies the setting.
func probeSMTPBlock(cfg *Config) []ValidationResult {
	names := SMTPBlockedUsers(EffectiveFirewallConfig(cfg))
	if len(names) == 0 {
		return nil
	}
	return []ValidationResult{{"warn", "firewall.smtp_block", SMTPBlockMessage(names)}}
}
