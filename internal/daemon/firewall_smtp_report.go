package daemon

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// smtpReportWindow is how far back direct mail counts as current use.
const smtpReportWindow = 7 * 24 * time.Hour

// smtpFindingUser matches the UID and user that lead the details of a direct
// SMTP finding.
var smtpFindingUser = regexp.MustCompile(`^UID: ([0-9]+) \(([^)]*)\), `)

// reportSMTPBlock tells the operator, before fw is applied, which users
// its smtp_block cuts off: those with a mail connection open now and those
// the direct SMTP detection saw recently. Connections are short, so the open
// ones alone would miss most senders.
func (d *Daemon) reportSMTPBlock(fw *firewall.FirewallConfig) {
	if !fw.SMTPRestricted() {
		return
	}
	names := config.SMTPBlockedUsers(fw)
	if d.store != nil {
		allowed := firewall.SMTPAllowedUIDs(fw.SMTPAllowUsers)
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
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	message := config.SMTPBlockMessage(names)
	csmlog.Warn(message, "accounts", strings.Join(names, ","))
	alert.TryEnqueue(d.alertCh, alert.Finding{
		Severity: alert.Warning, Check: "firewall", Timestamp: time.Now(), Message: message,
	})
}

// smtpBlockCovers reports whether fw restricts the destination of a direct
// SMTP finding. Its message ends in the destination, IPv6 in brackets.
func smtpBlockCovers(fw *firewall.FirewallConfig, f alert.Finding) bool {
	dst := f.Message[strings.LastIndexByte(f.Message, ' ')+1:]
	i := strings.LastIndexByte(dst, ':')
	port, err := strconv.Atoi(dst[i+1:])
	return err == nil && slices.Contains(fw.SMTPPorts, port) && (fw.IPv6 || !strings.HasPrefix(dst, "["))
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
