package daemon

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/netutil"
)

// smtpReportWindow is how far back direct mail counts as current use.
const smtpReportWindow = 7 * 24 * time.Hour

// smtpFindingUser matches the UID and user that lead the details of a direct
// SMTP finding.
var smtpFindingUser = regexp.MustCompile(`^UID: ([0-9]+) \(([^)]*)\), `)

// smtpReportedKey holds the restriction last reported as starting to apply.
const smtpReportedKey = "_smtp_block_reported"

func smtpRestrictionKey(fw *firewall.FirewallConfig, allowed []uint32) string {
	ports := slices.Compact(slices.Sorted(slices.Values(fw.SMTPPorts)))
	slices.Sort(allowed)
	return fmt.Sprintf("%v ipv6=%t uids=%v", ports, fw.IPv6, allowed)
}

// A failed apply or rollback must not suppress the next warning for the
// rejected policy. Keep the notice if the same restriction is still in force.
func (d *Daemon) forgetSMTPNoticeUnlessApplied(fw *firewall.FirewallConfig) {
	if d.store == nil {
		return
	}
	reported, ok := d.store.GetRaw(smtpReportedKey)
	if !ok {
		return
	}
	if fw == nil || !fw.Enabled || !fw.SMTPRestricted() ||
		reported != smtpRestrictionKey(fw, firewall.SMTPAllowedUIDs(fw.SMTPAllowUsers)) {
		d.store.DeleteRaw(smtpReportedKey)
	}
}

// reportSMTPBlock tells the operator, before fw is applied, which users
// its smtp_block cuts off: those with a mail connection open now and those
// the direct SMTP detection saw recently. Connections are short, so the open
// ones alone would miss most senders. When a restriction starts to apply it
// reports also without a name, because no record proves that nobody is cut off.
func (d *Daemon) reportSMTPBlock(fw *firewall.FirewallConfig) {
	if fw == nil || !fw.Enabled || !fw.SMTPRestricted() {
		d.forgetSMTPNoticeUnlessApplied(nil)
		return
	}
	var restriction string
	starts := true
	names := config.SMTPBlockedUsers(fw)
	if d.store != nil {
		allowed := firewall.SMTPAllowedUIDs(fw.SMTPAllowUsers)
		restriction = smtpRestrictionKey(fw, allowed)
		reported, _ := d.store.GetRaw(smtpReportedKey)
		starts = reported != restriction
		// The matcher collects and accepts nothing, so a busy history is
		// never held in memory.
		d.store.SearchHistorySince(time.Now().Add(-smtpReportWindow), 1, func(f alert.Finding) bool {
			if f.Check != "direct_smtp_egress" || !smtpBlockCovers(fw, f) {
				return false
			}
			// Not every sender is a hosting account: a web server or an
			// application under its own user is refused as well.
			uid, name := smtpFindingSender(f)
			if name != "" && !slices.Contains(allowed, uid) && !slices.Contains(names, name) {
				names = append(names, name)
			}
			return false
		})
	}
	if len(names) == 0 && !starts {
		return
	}
	message := "smtp_block refuses direct outgoing mail from every user except root, the host's mail server and smtp_allow_users." +
		" CSM has not seen anyone else send; websites can send through the local mail server."
	if len(names) > 0 {
		slices.Sort(names)
		message = config.SMTPBlockMessage(names)
	}
	message += smtpReportLimits(d.currentCfg(), fw.SMTPPorts)
	csmlog.Warn(message, "accounts", strings.Join(names, ","))
	queued := alert.TryEnqueue(d.alertCh, alert.Finding{
		Severity: alert.Warning, Check: "firewall", Timestamp: time.Now(), Message: message,
	})
	if queued && d.store != nil {
		d.store.SetRaw(smtpReportedKey, restriction)
	}
}

// smtpReportLimits says which senders the finding history cannot show.
func smtpReportLimits(cfg *config.Config, ports []int) string {
	if !checks.DirectSMTPEgressBackendEnabled(cfg, "bpf") && !checks.DirectSMTPEgressBackendEnabled(cfg, "legacy") {
		return " Others may be affected: direct SMTP detection is off, so earlier senders are not known."
	}
	var note string
	for _, entry := range cfg.InfraIPs {
		if netutil.ParseCIDROrIP(entry) != nil {
			note = " Others may be affected: direct SMTP detection does not record mail to infra_ips addresses."
			break
		}
	}
	for _, port := range ports {
		if !slices.Contains(cfg.Detection.DirectSMTPEgress.Ports, port) {
			return note + fmt.Sprintf(" Direct SMTP detection does not record mail on port %d.", port)
		}
	}
	return note
}

// smtpBlockCovers reports whether fw restricts the destination of a direct
// SMTP finding. Its message ends in the destination, IPv6 in brackets.
func smtpBlockCovers(fw *firewall.FirewallConfig, f alert.Finding) bool {
	dst := f.Message[strings.LastIndexByte(f.Message, ' ')+1:]
	peer, err := netip.ParseAddrPort(dst)
	if err != nil || !slices.Contains(fw.SMTPPorts, int(peer.Port())) {
		return false
	}
	// Direct SMTP detection includes this host's interface addresses.
	// The output chain accepts those connections over loopback.
	ip := peer.Addr().Unmap()
	local, _ := netutil.IsHostLocal(net.IP(ip.AsSlice()))
	return !local && (fw.IPv6 || ip.Is4())
}

// smtpFindingSender returns who opened the connection of a direct SMTP
// finding, or an empty name when the finding does not say.
func smtpFindingSender(f alert.Finding) (uint32, string) {
	m := smtpFindingUser.FindStringSubmatch(f.Details)
	if m == nil {
		return 0, ""
	}
	uid, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		return 0, ""
	}
	if m[2] == "" || m[2] == "uid:"+m[1] {
		return uint32(uid), "uid " + m[1] // as the open connections name it
	}
	return uint32(uid), m[2]
}
