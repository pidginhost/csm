package daemon

import (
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

// reportSMTPBlock tells the operator, before fw is applied, which accounts
// its smtp_block cuts off: those with a mail connection open now and those
// the direct SMTP detection saw recently. Connections are short, so the open
// ones alone would miss most senders.
func (d *Daemon) reportSMTPBlock(fw *firewall.FirewallConfig) {
	if !fw.SMTPRestricted() {
		return
	}
	names := config.SMTPBlockedUsers(fw)
	if d.store != nil {
		// The matcher collects and accepts nothing, so a busy history is
		// never held in memory.
		d.store.SearchHistorySince(time.Now().Add(-smtpReportWindow), 1, func(f alert.Finding) bool {
			if f.Check == "direct_smtp_egress" && f.TenantID != "" && smtpBlockRefuses(fw, f) && !slices.Contains(names, f.TenantID) {
				names = append(names, f.TenantID)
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

// smtpBlockRefuses reports whether the connection of a direct SMTP finding
// would be refused. Its message ends in the destination, IPv6 in brackets.
func smtpBlockRefuses(fw *firewall.FirewallConfig, f alert.Finding) bool {
	dst := f.Message[strings.LastIndexByte(f.Message, ' ')+1:]
	i := strings.LastIndexByte(dst, ':')
	port, err := strconv.Atoi(dst[i+1:])
	return err == nil && slices.Contains(fw.SMTPPorts, port) &&
		(fw.IPv6 || !strings.HasPrefix(dst, "[")) && !slices.Contains(fw.SMTPAllowUsers, f.TenantID)
}
