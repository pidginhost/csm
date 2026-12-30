package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/parseworker"
	"github.com/pidginhost/csm/internal/workerproc"
	"gopkg.in/yaml.v3"
)

func runFirewall() {
	if len(os.Args) < 3 {
		printFirewallUsage()
		os.Exit(1)
	}

	switch os.Args[2] {
	case "status":
		fwStatus()
	case "deny":
		fwSendIP("deny", control.CmdFirewallBlock, "Blocked via CLI", "")
	case "allow":
		fwSendIP("allow", control.CmdFirewallAllow, "Allowed via CLI", "")
	case "allow-port":
		fwAllowPort()
	case "remove-port":
		fwRemovePort()
	case "remove":
		fwRemove()
	case "forget":
		fwForget()
	case "grep":
		fwGrep()
	case "tempban":
		fwSendIP("tempban", control.CmdFirewallTempBan, "Tempban via CLI", "1h, 24h, 7d, 1h30m")
	case "tempallow":
		fwSendIP("tempallow", control.CmdFirewallTempAllow, "Temp allow via CLI", "4h, 1d, 30m")
	case "ports":
		fwPorts()
	case "flush":
		fwFlush()
	case "restart":
		fwRestart()
	case "apply-confirmed":
		fwApplyConfirmed()
	case "confirm":
		fwConfirm()
	case "rollback":
		fwRollback()
	case "deny-subnet":
		fwDenySubnet()
	case "remove-subnet":
		fwRemoveSubnet()
	case "deny-file":
		fwSendIPFile("deny-file", control.CmdFirewallDenyFile, "Bulk block via CLI", "Blocked")
	case "allow-file":
		fwSendIPFile("allow-file", control.CmdFirewallAllowFile, "Bulk allow via CLI", "Allowed")
	case "audit":
		fwAudit()
	case "actions":
		fwActions()
	case "profile":
		fwProfile()
	case "update-geoip":
		fwUpdateGeoIP()
	case "lookup":
		fwLookup()
	case "cf-status":
		fwCFStatus()
	default:
		fmt.Fprintf(os.Stderr, "Unknown firewall command: %s\n", os.Args[2])
		printFirewallUsage()
		os.Exit(1)
	}
}

func printFirewallUsage() {
	fmt.Fprintf(os.Stderr, `csm firewall - nftables firewall management

Usage: csm firewall <command> [args]

Commands:
  status                            Show firewall status and statistics
  deny <ip> [reason]                Block an IP permanently
  allow <ip> [reason]               Add IP to allowed list (all ports)
  allow-port <ip> <port> [reason]   Allow IP on specific port only (e.g. MySQL 3306)
  remove-port <ip> <port>           Remove port-specific allow
  remove <ip>                       Remove IP from blocked and allowed lists
  forget <ip>                       Clear IP's local threat score (keeps block/allow/whitelist)
  grep <pattern>                    Search blocked/allowed IPs by pattern
  tempban <ip> <duration> [reason]  Temporary block (e.g. 24h, 7d, 1h30m)
  tempallow <ip> <duration> [reason] Temporary allow (e.g. 4h, 1d)
  ports                             Show configured port rules
  flush                             Remove all blocked IPs (subnet blocks kept)
  restart                           Reapply full firewall ruleset
  apply-confirmed <minutes>         Apply rules with auto-rollback timer (like Juniper commit confirmed)
  confirm                           Confirm applied rules (cancel rollback timer)
  rollback {status|confirm|revert}  Manage pending config rollback timer
  deny-subnet <cidr> [reason]         Block a subnet (e.g. 1.2.3.0/24)
  remove-subnet <cidr>                Remove subnet block
  deny-file <path>                    Bulk block IPs from file (one per line)
  allow-file <path>                 Bulk allow IPs from file (one per line)
  audit [limit]                     Show recent firewall audit log (default: 50)
  actions [resolve <id> applied|rejected [note]]
                                    Show firewall actions awaiting recovery, or record an outcome
  profile save <name>               Save current firewall config as named profile
  profile list                      List saved profiles
  profile restore <name>            Restore firewall config from profile
  update-geoip                      Download/update country IP block lists
  lookup <ip>                       Look up IP country and block status
  cf-status                         Show Cloudflare IP whitelist status
`)
}

// fwArgs returns positional args after "firewall <subcmd>", skipping --config pairs.
func fwArgs() []string {
	if len(os.Args) <= 3 {
		return nil
	}
	var args []string
	skip := false
	for _, arg := range os.Args[3:] {
		if skip {
			skip = false
			continue
		}
		if arg == "--config" {
			skip = true
			continue
		}
		args = append(args, arg)
	}
	return args
}

// Validate the global options before splitting off a rollback subcommand.
// Otherwise a missing config path can swallow a request for help.
func fwCommandArgs(verb string) []string {
	args, _, ok := responseConfigArgs(os.Args[3:])
	if !ok {
		fmt.Fprintf(os.Stderr, "--config and --config-dir require a path\nUsage: csm firewall %s\n", verb)
		os.Exit(1)
	}
	return args
}

func fwNoArgs(verb string, args []string) {
	if isHelpRequest(args) {
		fmt.Printf("Usage: csm firewall %s\n", verb)
		os.Exit(0)
	}
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument: %s\nUsage: csm firewall %s\n", args[0], verb)
		os.Exit(1)
	}
}

func decodeFirewallAck(raw json.RawMessage) (string, error) {
	var ack control.FirewallAckResult
	if err := json.Unmarshal(raw, &ack); err != nil {
		return "", fmt.Errorf("decoding result: %w", err)
	}
	return ack.Message, nil
}

// Multi-step commands must report the replies they received even if a
// later step fails or sends an unreadable reply.
func sendFirewallAck(cmd string, args any) (string, error) {
	raw, err := sendControl(cmd, args)
	if err != nil {
		return "", err
	}
	return decodeFirewallAck(raw)
}

func printFirewallAck(cmd string, args any) {
	message, err := sendFirewallAck(cmd, args)
	exitOnControlError(err)
	fmt.Println(message)
}

// decodeFirewallList decodes a list result from a raw daemon reply.
func decodeFirewallList(raw json.RawMessage) control.FirewallListResult {
	var r control.FirewallListResult
	if err := json.Unmarshal(raw, &r); err != nil {
		fmt.Fprintf(os.Stderr, "csm: decoding result: %v\n", err)
		os.Exit(1)
	}
	return r
}

// The commands an operator needs for the rules a disabled firewall leaves in
// the kernel. CSM never removes them by itself.
const (
	fwRemoveRulesCommand = "nft delete table inet csm"
	fwListRulesCommand   = "nft list table inet csm"
)

// fwStatusHead renders the status line. A disabled firewall whose rules still
// enforce, or may, must not read as off.
func fwStatusHead(s control.FirewallStatusResult) string {
	const next = "\n             "
	switch {
	case s.Enabled:
		return "Status:      ACTIVE\n"
	case s.RulesLeft:
		return "Status:      DISABLED, but rules and blocks from an earlier run are still enforcing" +
			next + "Remove them: " + fwRemoveRulesCommand + "\n"
	case s.RulesLeftError != "":
		return "Status:      DISABLED, but CSM cannot tell whether old rules are still enforcing: " + s.RulesLeftError +
			next + "Check with:  " + fwListRulesCommand +
			next + "Remove them: " + fwRemoveRulesCommand + "\n"
	}
	return "Status:      DISABLED\n"
}

func fwStatus() {
	raw := requireDaemon(control.CmdFirewallStatus, nil)
	var s control.FirewallStatusResult
	if err := json.Unmarshal(raw, &s); err != nil {
		fmt.Fprintf(os.Stderr, "csm: decoding result: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("CSM Firewall Status\n")
	fmt.Printf("===================\n")
	fmt.Print(fwStatusHead(s))
	fmt.Printf("TCP In:      %s\n", fmtPortsStr(s.TCPIn))
	fmt.Printf("TCP Out:     %s\n", fmtPortsStr(s.TCPOut))
	fmt.Printf("UDP In:      %s\n", fmtPortsStr(s.UDPIn))
	fmt.Printf("UDP Out:     %s\n", fmtPortsStr(s.UDPOut))
	fmt.Printf("Restricted:  %s\n", fmtPortsStr(s.Restricted))
	fmt.Printf("Passive FTP: %d-%d\n", s.PassiveFTPStart, s.PassiveFTPEnd)
	for i, line := range s.TCPOutAllow {
		label := ""
		if i == 0 {
			label = "Out Allow:"
		}
		fmt.Printf("%-12s %s\n", label, line)
	}
	for i, line := range s.ProtocolAllow {
		label := ""
		if i == 0 {
			label = "Proto Allow:"
		}
		fmt.Printf("%-12s %s\n", label, line)
	}
	for i, line := range s.TCPInAllow {
		label := ""
		if i == 0 {
			label = "In Allow:"
		}
		fmt.Printf("%-12s %s\n", label, line)
	}
	fmt.Printf("Infra IPs:   %d entries\n", s.InfraIPCount)
	if s.StateError != "" {
		fmt.Printf("Blocked:     unknown (cannot read firewall state: %s)\nAllowed:     unknown\n", s.StateError)
	} else {
		fmt.Printf("Blocked:     %d IPs, %d subnets\n", s.BlockedCount, s.BlockedNetCount)
		fmt.Printf("Allowed:     %d IPs\n", s.AllowedCount)
	}
	fmt.Printf("SYN Flood:   %v\n", s.SYNFlood)
	fmt.Printf("Rate Limit:  %d conn/min\n", s.ConnRateLimit)
	fmt.Printf("Drop Log:    %v", s.LogDropped)
	if s.LogDropped {
		fmt.Printf(" (%d/min)", s.LogRate)
	}
	fmt.Println()

	if len(s.RecentBlocked) > 0 {
		fmt.Printf("\nRecently Blocked:\n")
		for _, b := range s.RecentBlocked {
			ts := b.BlockedAt
			if t, err := time.Parse(time.RFC3339, b.BlockedAt); err == nil {
				ts = fmt.Sprintf("%s ago", time.Since(t).Truncate(time.Minute))
			}
			expires := "permanent"
			if b.ExpiresAt != "" {
				if t, err := time.Parse(time.RFC3339, b.ExpiresAt); err == nil {
					expires = fmt.Sprintf("%s remaining", time.Until(t).Truncate(time.Minute))
				} else {
					expires = b.ExpiresAt
				}
			}
			fmt.Printf("  %-18s %s  (%s)  %s\n", b.IP, ts, expires, b.Reason)
		}
		if s.BlockedCount > len(s.RecentBlocked) {
			fmt.Printf("  ... and %d more\n", s.BlockedCount-len(s.RecentBlocked))
		}
	}
}

// fwSendIP sends one address to the daemon and prints its reply. A command
// with a durationHint takes a duration after the address.
func fwSendIP(verb, cmd, defaultReason, durationHint string) {
	usage := "Usage: csm firewall " + verb + " <ip> [reason]"
	need := 1
	if durationHint != "" {
		usage = "Usage: csm firewall " + verb + " <ip> <duration> [reason]"
		need = 2
	}
	args := fwArgs()
	if isHelpRequest(args) {
		fmt.Println(usage)
		return
	}
	if len(args) < need {
		fmt.Fprintln(os.Stderr, usage)
		if durationHint != "" {
			fmt.Fprintf(os.Stderr, "  Duration examples: %s\n", durationHint)
		}
		os.Exit(1)
	}

	req := control.FirewallIPArgs{IP: args[0]}
	if net.ParseIP(req.IP) == nil {
		fmt.Fprintf(os.Stderr, "Invalid IP address: %s\n", req.IP)
		os.Exit(1)
	}
	if durationHint != "" {
		duration, err := parseFWDuration(args[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid duration '%s': %v\n", args[1], err)
			os.Exit(1)
		}
		req.Timeout = duration.String()
	}
	reason, reasonErr := parseReason(args[need:], defaultReason)
	if reasonErr != nil {
		fmt.Fprintf(os.Stderr, "%v\n", reasonErr)
		os.Exit(1)
	}
	req.Reason = reason

	printFirewallAck(cmd, req)
}

func fwAllowPort() {
	args := fwArgs()
	if len(args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall allow-port <ip> <port> [reason]\n")
		fmt.Fprintf(os.Stderr, "  Example: csm firewall allow-port 203.0.113.10 3306 example-admin MySQL\n")
		os.Exit(1)
	}

	ip := args[0]
	if net.ParseIP(ip) == nil {
		fmt.Fprintf(os.Stderr, "Invalid IP: %s\n", ip)
		os.Exit(1)
	}

	port, err := strconv.Atoi(args[1])
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintf(os.Stderr, "Invalid port: %s\n", args[1])
		os.Exit(1)
	}

	reason := "Port allow via CLI"
	if len(args) > 2 {
		reason = strings.Join(args[2:], " ")
	}

	printFirewallAck(control.CmdFirewallAllowPort, control.FirewallPortArgs{
		IP:     ip,
		Port:   port,
		Proto:  "tcp",
		Reason: reason,
	})
	fmt.Println("Run 'csm firewall restart' to apply the rule.")
}

func fwRemovePort() {
	args := fwArgs()
	if len(args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall remove-port <ip> <port>\n")
		os.Exit(1)
	}

	ip := args[0]
	if net.ParseIP(ip) == nil {
		fmt.Fprintf(os.Stderr, "Invalid IP: %s\n", ip)
		os.Exit(1)
	}
	port, err := strconv.Atoi(args[1])
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintf(os.Stderr, "Invalid port: %s\n", args[1])
		os.Exit(1)
	}

	printFirewallAck(control.CmdFirewallRemovePort, control.FirewallPortArgs{
		IP:    ip,
		Port:  port,
		Proto: "tcp",
	})
	fmt.Println("Run 'csm firewall restart' to apply the change.")
}

// fwRemove dispatches both Unblock and RemoveAllow and combines the output.
// Preserves the old behaviour of "remove IP from both blocked and allow
// lists" without a protocol-level combined op. The engine accepts an address
// that is not in a list, so an error on either side is a real failure.
func fwRemove() {
	args := fwArgs()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall remove <ip>\n")
		os.Exit(1)
	}

	ip := args[0]
	if net.ParseIP(ip) == nil {
		fmt.Fprintf(os.Stderr, "Invalid IP address: %s\n", ip)
		os.Exit(1)
	}

	unblock, errUnblock := sendFirewallAck(control.CmdFirewallUnblock, control.FirewallIPArgs{IP: ip})
	remove, errAllow := sendFirewallAck(control.CmdFirewallRemoveAllow, control.FirewallIPArgs{IP: ip})
	// The unblock can also warn about a covering subnet. Keep that warning.
	const suffix = " (warning: " + blockop.AuditPendingWarning + ")"
	if strings.Contains(unblock, blockop.AuditPendingWarning) && strings.HasSuffix(remove, suffix) {
		unblock = strings.Replace(unblock, blockop.AuditPendingWarning, blockop.BatchAuditPendingWarning, 1)
		remove = strings.TrimSuffix(remove, suffix)
	}
	if errUnblock == nil {
		fmt.Println(unblock)
	} else {
		fmt.Fprintf(os.Stderr, "csm: unblock: %v\n", errUnblock)
	}
	if errAllow == nil {
		fmt.Println(remove)
	} else {
		fmt.Fprintf(os.Stderr, "csm: remove-allow: %v\n", errAllow)
	}
	if errUnblock != nil || errAllow != nil {
		os.Exit(1)
	}
}

func fwGrep() {
	args := fwArgs()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall grep <pattern>\n")
		os.Exit(1)
	}

	raw := requireDaemon(control.CmdFirewallGrep, control.FirewallGrepArgs{Pattern: args[0]})
	list := decodeFirewallList(raw)
	if len(list.Lines) == 0 {
		fmt.Printf("No matches for '%s'\n", args[0])
		return
	}
	for _, line := range list.Lines {
		fmt.Println(line)
	}
}

func fwPorts() {
	raw := requireDaemon(control.CmdFirewallPorts, nil)
	list := decodeFirewallList(raw)
	for _, line := range list.Lines {
		fmt.Println(line)
	}
}

func fwFlush() {
	fwNoArgs("flush", fwCommandArgs("flush"))
	printFirewallAck(control.CmdFirewallFlush, nil)
}

func fwRestart() {
	fwNoArgs("restart", fwCommandArgs("restart"))
	printFirewallAck(control.CmdFirewallRestart, nil)
}

// --- Helpers ---

// fmtPortsStr renders a slice of port strings as a comma-joined list, or
// "(none)" if empty. Matches the wire schema emitted by the daemon's
// handleFirewallStatus (FirewallStatusResult carries []string port lists).
func fmtPortsStr(ports []string) string {
	if len(ports) == 0 {
		return "(none)"
	}
	s := strings.Join(ports, ",")
	if len(s) > 60 {
		return fmt.Sprintf("%d ports", len(ports))
	}
	return s
}

func fwProfile() {
	args := fwArgs()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall profile <save|list|restore> [name]\n")
		os.Exit(1)
	}

	cfg := loadConfigLite()
	profileDir := cfg.StatePath + "/firewall/profiles"
	_ = os.MkdirAll(profileDir, 0700)

	switch args[0] {
	case "save":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Usage: csm firewall profile save <name>\n")
			os.Exit(1)
		}
		name := filepath.Base(args[1]) // sanitize - prevent path traversal
		src := cfg.ConfigFile
		// #nosec G304 -- operator-configured ConfigFile from csm.yaml/CLI.
		data, err := os.ReadFile(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading config: %v\n", err)
			os.Exit(1)
		}
		dst := filepath.Join(profileDir, name+".yaml")
		if err := writeFileAtomic(dst, data, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving profile: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Profile saved: %s\n", dst)

	case "list":
		entries, _ := os.ReadDir(profileDir)
		if len(entries) == 0 {
			fmt.Println("No saved profiles.")
			return
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
				info, _ := e.Info()
				name := strings.TrimSuffix(e.Name(), ".yaml")
				ts := ""
				if info != nil {
					ts = info.ModTime().Format("2006-01-02 15:04:05")
				}
				fmt.Printf("  %-20s %s\n", name, ts)
			}
		}

	case "restore":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "Usage: csm firewall profile restore <name>\n")
			os.Exit(1)
		}
		name := filepath.Base(args[1]) // sanitize - prevent path traversal
		src := filepath.Join(profileDir, name+".yaml")
		// #nosec G304 -- name sanitized with filepath.Base; filepath.Join under profileDir.
		data, err := os.ReadFile(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Profile not found: %s\n", name)
			os.Exit(1)
		}
		if err := restoreFirewallProfile(cfg.ConfigFile, cfg.ConfigDir, data); err != nil {
			fmt.Fprintf(os.Stderr, "Error restoring profile: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Firewall settings restored from profile: %s\n", name)
		fmt.Println("Run 'csm firewall restart' to apply them.")

	default:
		fmt.Fprintf(os.Stderr, "Unknown profile command: %s\n", args[0])
		os.Exit(1)
	}
}

// restoreFirewallProfile puts the firewall section of a saved profile into the
// current config. A profile is a copy of the whole config, and its other
// sections are as old as the profile.
func restoreFirewallProfile(cfgPath, confDir string, profile []byte) error {
	section, saved, err := firewallSection(profile)
	if err != nil {
		return fmt.Errorf("reading profile: %w", err)
	}

	raw, err := sendControl(control.CmdFirewallRollbackStatus, nil)
	if err != nil && !errors.Is(err, errDaemonNotRunning) {
		return fmt.Errorf("checking for a pending rollback: %w", err)
	}
	if err == nil {
		var st control.FirewallRollbackStatus
		if decodeErr := json.Unmarshal(raw, &st); decodeErr != nil {
			return fmt.Errorf("checking for a pending rollback: %w", decodeErr)
		}
		if st.Pending {
			return errors.New("a firewall rollback is pending; run 'csm firewall rollback confirm' or 'csm firewall rollback revert' first")
		}
	}

	// #nosec G304 -- operator-configured config path.
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("reading config: %w", err)
	}
	disk, err := config.LoadBytes(data)
	if err != nil {
		return err
	}
	confdHash, err := integrity.HashConfDir(confDir, disk.ConfD.IntegrityExempt)
	if err != nil {
		return fmt.Errorf("hashing conf.d: %w", err)
	}
	// Saving signs the whole config, so it must not sign other edits unseen.
	if integrity.HashConfigStableBytes(data) != disk.Integrity.ConfigHash || confdHash != disk.Integrity.ConfdHash {
		return errors.New("the config or a drop-in changed since it was last signed; review it and run 'csm rehash' first")
	}

	edited, err := config.YAMLEdit(data, []config.YAMLChange{{Path: []string{"firewall"}, Value: section}})
	if err != nil {
		return err
	}
	if _, restored, sectionErr := firewallSection(edited); sectionErr != nil || !reflect.DeepEqual(restored, saved) {
		return errors.New("the firewall section of the config could not be replaced; edit it by hand")
	}
	effective, err := config.LoadBytesWithDir(edited, confDir)
	if err != nil {
		return err
	}
	for _, r := range append(config.Validate(effective), config.ValidateDeepSection(effective, "firewall")...) {
		if r.Level == "error" {
			return errors.New(r.String())
		}
	}
	clone, err := config.LoadBytes(edited)
	if err != nil {
		return err
	}
	clone.ConfigFile, clone.ConfigDir = cfgPath, confDir
	return integrity.SignAndSavePreserving(cfgPath, confDir, edited, clone, disk.Integrity.BinaryHash)
}

// firewallSection returns the firewall section of a config, as written and
// decoded.
func firewallSection(data []byte) (*yaml.Node, map[string]any, error) {
	var doc struct {
		Firewall yaml.Node `yaml:"firewall"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	var decoded map[string]any
	if err := doc.Firewall.Decode(&decoded); err != nil {
		return nil, nil, err
	}
	if len(decoded) == 0 {
		return nil, nil, errors.New("no firewall section")
	}
	return &doc.Firewall, decoded, nil
}

func fwUpdateGeoIP() {
	cfg := loadConfigLite()
	fwCfg := cfg.Firewall

	codes := fwCfg.CountryBlock
	if len(codes) == 0 {
		fmt.Fprintf(os.Stderr, "No country_block codes configured in firewall config.\n")
		fmt.Fprintf(os.Stderr, "Add country codes to firewall.country_block in csm.yaml\n")
		os.Exit(1)
	}

	if err := updateCountryLists(cfg, geoip.Update, readCountryRanges); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

type geoIPDownload func(dbDir, accountID, licenseKey string, editions []string) []geoip.EditionResult

// updateCountryLists downloads the GeoLite2 database when there are
// credentials for it, writes the lists of the blocked countries from it, and
// has the running firewall load them.
func updateCountryLists(cfg *config.Config, download geoIPDownload, read geoip.CountryReader) error {
	dbDir := filepath.Join(cfg.StatePath, "geoip")
	editions := geoip.WithCountryEdition(cfg.GeoIP.Editions)
	credentials := cfg.GeoIP.AccountID != "" && cfg.GeoIP.LicenseKey != ""
	var problems []error
	newDatabase := false
	if credentials {
		fmt.Fprintf(os.Stderr, "Checking MaxMind for updates...\n")
		for _, r := range download(dbDir, cfg.GeoIP.AccountID, cfg.GeoIP.LicenseKey, editions) {
			if r.Status == "error" {
				problems = append(problems, fmt.Errorf("%s was not updated: %w", r.Edition, r.Err))
				continue
			}
			newDatabase = newDatabase || r.Status == "updated"
			fmt.Fprintf(os.Stderr, "  %s: %s\n", r.Edition, strings.ReplaceAll(r.Status, "_", " "))
		}
	}
	db := geoip.CountryDatabase(dbDir, editions)
	if db == "" {
		problems = append(problems, fmt.Errorf("country lists are made from a GeoLite2 database, and there is none in %s", dbDir))
		if !credentials {
			problems = append(problems, errors.New("set geoip.account_id and geoip.license_key from a free MaxMind account, or copy GeoLite2-Country.mmdb there, then run this command again"))
		}
		return errors.Join(problems...)
	}
	dir := firewall.CountryDBDir(cfg.Firewall, cfg.StatePath)
	changed, built, err := firewall.UpdateCountryLists(context.Background(), dir, cfg.Firewall.CountryBlock, db, read)
	if err != nil {
		problems = append(problems, err)
	}
	if !built.IsZero() {
		fmt.Printf("Updated %d country list files in %s from %s built %s\n", len(changed), dir, filepath.Base(db), built.Format("2006-01-02"))
		fmt.Println("If you changed firewall.country_block, run 'csm firewall restart' to apply it.")
	}
	// Also without changed lists: an earlier run may not have reached the daemon.
	if newDatabase || !built.IsZero() {
		tryReloadDaemon(control.CmdGeoIPReload)
	}
	return errors.Join(problems...)
}

// readCountryRanges reads the database in a parse worker.
func readCountryRanges(ctx context.Context, db *os.File, codes []string) (geoip.CountryRanges, error) {
	binary, err := ownBinary()
	if err != nil {
		return geoip.CountryRanges{}, err
	}
	unit, err := cliParseWorkerUnit(binary)
	if err != nil {
		return geoip.CountryRanges{}, err
	}
	return parseworker.ReadCountryRanges(ctx, parseworker.ListerConfig{Launch: workerproc.UnitLauncher(unit), Log: unit.Log}, db, codes)
}

// geoIPLookupDirs lists the database directories `csm firewall lookup` should
// consult, most specific first.
//
// Two separate stores exist. The country-block feature keeps its own copy,
// filled by `csm firewall update-geoip` and the daemon; lookups use the GeoLite2
// databases that the top-level `csm update-geoip` downloads under the state
// path. Reading only the first meant the CLI reported no GeoIP data on hosts
// where the daemon had both databases loaded and resolving.
func geoIPLookupDirs(countryDBDir, statePath string) []string {
	var dirs []string
	if countryDBDir != "" {
		dirs = append(dirs, countryDBDir)
	}
	if statePath != "" {
		dirs = append(dirs, filepath.Join(statePath, "geoip"))
	}
	return dirs
}

// geoIPReportLines renders what the lookup actually resolved. The ASN
// database is opened on every lookup; reporting only the country threw its
// answer away, and the network an address belongs to is usually what the
// operator running this command is after. Fields the databases did not
// supply are omitted rather than printed empty, so a country-only result
// from the country-block store does not look like a failed lookup.
func geoIPReportLines(countries []string, info geoip.Info) []string {
	var lines []string
	if len(countries) > 0 {
		lines = append(lines, fmt.Sprintf("COUNTRY  %s", strings.Join(countries, ", ")))
	}
	if info.City != "" {
		lines = append(lines, fmt.Sprintf("CITY     %s", info.City))
	}
	switch {
	case info.ASN != 0 && info.ASOrg != "":
		lines = append(lines, fmt.Sprintf("ASN      AS%d (%s)", info.ASN, info.ASOrg))
	case info.ASN != 0:
		lines = append(lines, fmt.Sprintf("ASN      AS%d", info.ASN))
	case info.ASOrg != "":
		lines = append(lines, fmt.Sprintf("ASN      %s", info.ASOrg))
	}
	if info.Network != "" {
		lines = append(lines, fmt.Sprintf("NETWORK  %s", info.Network))
	}
	return lines
}

// geoIPUnavailableAdvice names the downloader for the lookup databases,
// rather than the separate country-block store updater.
func geoIPUnavailableAdvice() string {
	return "COUNTRY  unknown (no GeoIP database - run 'csm update-geoip')"
}

func fwLookup() {
	args := fwArgs()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall lookup <ip>\n")
		os.Exit(1)
	}

	ip := args[0]
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		fmt.Fprintf(os.Stderr, "Invalid IP: %s\n", ip)
		os.Exit(1)
	}

	cfg := loadConfigLite()
	fwCfg := config.EffectiveFirewallConfig(cfg)

	// Check block status
	state, err := firewall.LoadState(cfg.StatePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm: cannot read the firewall state: %v\n", err)
		os.Exit(1)
	}
	for _, b := range state.Blocked {
		if parsedIP.Equal(net.ParseIP(b.IP)) {
			ago := time.Since(b.BlockedAt).Truncate(time.Minute)
			fmt.Printf("BLOCKED  since %s ago  %s\n", ago, b.Reason)
		}
	}
	for _, s := range state.BlockedNet {
		_, network, err := net.ParseCIDR(s.CIDR)
		if err == nil && network.Contains(parsedIP) {
			fmt.Printf("SUBNET   %s  %s\n", s.CIDR, s.Reason)
		}
	}
	for _, a := range state.Allowed {
		if parsedIP.Equal(net.ParseIP(a.IP)) {
			fmt.Printf("ALLOWED  %s\n", a.Reason)
		}
	}
	for _, infra := range fwCfg.InfraIPs {
		_, network, err := net.ParseCIDR(infra)
		if err == nil && network.Contains(parsedIP) {
			fmt.Printf("INFRA    %s\n", infra)
		} else if infraIP := net.ParseIP(infra); infraIP != nil && infraIP.Equal(parsedIP) {
			fmt.Printf("INFRA    exact match\n")
		}
	}

	// Check CF whitelist. The saved list outlives cloudflare.enabled.
	var cfIPv4, cfIPv6 []string
	if cfg.Cloudflare.Enabled {
		cfIPv4, cfIPv6 = firewall.LoadCFState(cfg.StatePath)
	}
	for _, cidr := range append(cfIPv4, cfIPv6...) {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil && network.Contains(parsedIP) {
			fmt.Printf("CF_WHITELIST  %s (ports 80, 443 only)\n", cidr)
			break
		}
	}

	// Preserve country-source precedence while independently resolving
	// network details. A country hit must not hide the daemon's ASN/City DBs.
	var countries []string
	var geoInfo geoip.Info
	for _, dir := range geoIPLookupDirs(firewall.CountryDBDir(cfg.Firewall, cfg.StatePath), cfg.StatePath) {
		if len(countries) == 0 {
			countries = firewall.LookupIP(dir, ip)
		}
		if db := geoip.Open(dir, cfg.GeoIP.Editions...); db != nil {
			info := db.Lookup(ip)
			db.Close()
			if len(countries) == 0 && info.Country != "" {
				countries = []string{info.Country}
			}
			if geoInfo.City == "" {
				geoInfo.City = info.City
			}
			if geoInfo.Network == "" {
				geoInfo.Network = info.Network
			}
			if geoInfo.ASN == 0 && geoInfo.ASOrg == "" {
				geoInfo.ASN, geoInfo.ASOrg = info.ASN, info.ASOrg
			}
		}
	}
	if lines := geoIPReportLines(countries, geoInfo); len(lines) > 0 {
		for _, line := range lines {
			fmt.Println(line)
		}
		for _, code := range countries {
			for _, blocked := range cfg.Firewall.CountryBlock {
				if strings.EqualFold(code, blocked) {
					fmt.Printf("         %s is in country_block list\n", code)
				}
			}
		}
	} else {
		fmt.Println(geoIPUnavailableAdvice())
	}
}

func parseFWDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || days <= 0 || days > int(math.MaxInt64/(24*time.Hour)) {
			return 0, fmt.Errorf("invalid day count")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err == nil && d <= 0 {
		return 0, errors.New("must be longer than zero")
	}
	return d, err
}

func fwApplyConfirmed() {
	args := fwArgs()
	minutes := 3
	if len(args) > 0 {
		n, err := strconv.Atoi(args[0])
		if err != nil || n < 1 || n > 60 {
			fmt.Fprintf(os.Stderr, "Invalid minutes '%s': use a whole number from 1 to 60\n", args[0])
			os.Exit(1)
		}
		minutes = n
	}

	printFirewallAck(control.CmdFirewallApplyConfirmed, control.FirewallApplyConfirmedArgs{
		Minutes: minutes,
	})
	fmt.Printf("\n*** CONFIRM within %d minutes or rules will be rolled back ***\n", minutes)
	fmt.Printf("Run: csm firewall confirm\n")
}

func fwConfirm() {
	fwNoArgs("confirm", fwCommandArgs("confirm"))
	printFirewallAck(control.CmdFirewallConfirm, nil)
}

func fwRollback() {
	const verb = "rollback {status|confirm|revert}"
	args := fwCommandArgs(verb)
	if isHelpRequest(args) {
		fmt.Printf("Usage: csm firewall %s\n", verb)
		return
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: csm firewall", verb)
		fmt.Fprintln(os.Stderr, "  status   show pending tentative apply, if any")
		fmt.Fprintln(os.Stderr, "  confirm  drop the snapshot; pending change becomes permanent")
		fmt.Fprintln(os.Stderr, "  revert   restore previous config and restart the daemon")
		os.Exit(1)
	}
	switch args[0] {
	case "status":
		fwNoArgs("rollback status", args[1:])
		raw := requireDaemon(control.CmdFirewallRollbackStatus, nil)
		var st control.FirewallRollbackStatus
		if err := json.Unmarshal(raw, &st); err != nil {
			fmt.Fprintf(os.Stderr, "csm: decoding result: %v\n", err)
			os.Exit(1)
		}
		if !st.Pending {
			fmt.Println("no pending firewall rollback")
			return
		}
		fmt.Printf("Pending firewall rollback\n")
		fmt.Printf("  applied at:        %s\n", st.AppliedAtRFC3339)
		fmt.Printf("  expires at:        %s\n", st.ExpiresAtRFC3339)
		fmt.Printf("  seconds remaining: %d\n", st.SecondsRemaining)
		fmt.Printf("  applied by:        %s\n", st.AppliedBy)
		fmt.Printf("  prev config hash:  %s\n", st.PrevHash)
		fmt.Printf("  new  config hash:  %s\n", st.NewHash)
	case "confirm":
		fwNoArgs("rollback confirm", args[1:])
		printFirewallAck(control.CmdFirewallRollbackOK, nil)
	case "revert":
		fwNoArgs("rollback revert", args[1:])
		printFirewallAck(control.CmdFirewallRollbackRevert, nil)
	default:
		fmt.Fprintf(os.Stderr, "unknown rollback subcommand: %s\n", args[0])
		os.Exit(1)
	}
}

func fwDenySubnet() {
	args := fwArgs()
	if isHelpRequest(args) {
		fmt.Printf("Usage: csm firewall deny-subnet <cidr> [reason]\n")
		return
	}
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall deny-subnet <cidr> [reason]\n")
		fmt.Fprintf(os.Stderr, "  Example: csm firewall deny-subnet 1.2.3.0/24 brute force range\n")
		os.Exit(1)
	}

	cidr := args[0]
	if !strings.Contains(cidr, "/") {
		fmt.Fprintf(os.Stderr, "Invalid CIDR: %s (must include prefix, e.g. /24)\n", cidr)
		os.Exit(1)
	}

	reason, reasonErr := parseReason(args[1:], "Blocked via CLI")
	if reasonErr != nil {
		fmt.Fprintf(os.Stderr, "%v\n", reasonErr)
		os.Exit(1)
	}

	printFirewallAck(control.CmdFirewallDenySubnet, control.FirewallSubnetArgs{
		CIDR:   cidr,
		Reason: reason,
	})
}

func fwRemoveSubnet() {
	args := fwArgs()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall remove-subnet <cidr>\n")
		os.Exit(1)
	}

	printFirewallAck(control.CmdFirewallRemoveSubnet, control.FirewallSubnetArgs{
		CIDR: args[0],
	})
}

// readIPList parses a file of one-IP-per-line entries (optional `# reason`
// suffix or full-line `#` comments). Invalid IPs are kept in the slice;
// the daemon reports them as "skipped" in its reply so the aggregate
// counts match the old single-engine code path.
func readIPList(path string) ([]string, error) {
	// #nosec G304 -- operator-supplied path from CLI arg.
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening file: %w", err)
	}
	defer func() { _ = f.Close() }()

	var ips []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Format: "IP" or "IP # reason". Take the first field as the IP.
		if idx := strings.Index(line, "#"); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ips = append(ips, fields[0])
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading file: %w", err)
	}
	return ips, nil
}

// parseAckCounts pulls Blocked/Allowed, failed, and skipped counts out of
// the daemon's ack message. Returns (succeeded, failed, skipped). The
// daemon formats the line as either:
//
//	"<verb> N, failed F, skipped S invalid"
//	"<verb> N, skipped S invalid"
//
// so we try both forms.
func parseAckCounts(msg string) (int, int, int) {
	var n, f, s int
	if _, err := fmt.Sscanf(msg, "Blocked %d, failed %d, skipped %d invalid", &n, &f, &s); err == nil {
		return n, f, s
	}
	if _, err := fmt.Sscanf(msg, "Blocked %d, skipped %d invalid", &n, &s); err == nil {
		return n, 0, s
	}
	if _, err := fmt.Sscanf(msg, "Allowed %d, failed %d, skipped %d invalid", &n, &f, &s); err == nil {
		return n, f, s
	}
	if _, err := fmt.Sscanf(msg, "Allowed %d, skipped %d invalid", &n, &s); err == nil {
		return n, 0, s
	}
	return 0, 0, 0
}

// fwSendIPFile sends the addresses listed in a file in batches and prints
// the totals; done names what succeeded ("Blocked" or "Allowed").
func fwSendIPFile(verb, cmd, reason, done string) {
	args := fwArgs()
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "Usage: csm firewall %s <path>\n", verb)
		fmt.Fprintf(os.Stderr, "  File format: one IP per line, optional # comment\n")
		os.Exit(1)
	}

	ips, err := readIPList(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	const batchSize = 1000
	const suffix = " (warning: " + blockop.BatchAuditPendingWarning + ")"
	var succeeded, failed, skipped int
	var warning string
	var batchErr error
	for i := 0; i < len(ips); i += batchSize {
		end := min(i+batchSize, len(ips))
		msg, sendErr := sendFirewallAck(cmd, control.FirewallFileArgs{
			IPs:    ips[i:end],
			Reason: reason,
		})
		if sendErr != nil {
			batchErr = sendErr
			break
		}
		// The daemon reports a late audit per batch. Keep it once for the file.
		if strings.HasSuffix(msg, suffix) {
			warning = suffix
		}
		n, f, s := parseAckCounts(msg)
		succeeded += n
		failed += f
		skipped += s
	}
	if failed > 0 {
		fmt.Printf("%s %d, failed %d, skipped %d invalid%s\n", done, succeeded, failed, skipped, warning)
	} else if batchErr == nil || succeeded+skipped > 0 {
		fmt.Printf("%s %d, skipped %d invalid%s\n", done, succeeded, skipped, warning)
	}
	exitOnControlError(batchErr)
	if failed > 0 {
		os.Exit(1)
	}
}

func fwAudit() {
	args := fwArgs()
	limit := 50
	if len(args) > 0 {
		n, err := strconv.Atoi(args[0])
		if err != nil || n < 1 {
			fmt.Fprintf(os.Stderr, "Invalid limit '%s': use a positive whole number\n", args[0])
			os.Exit(1)
		}
		limit = n
	}

	raw := requireDaemon(control.CmdFirewallAudit, control.FirewallAuditArgs{Limit: limit})
	list := decodeFirewallList(raw)
	if len(list.Lines) == 0 {
		fmt.Println("No audit entries.")
		return
	}
	for _, line := range list.Lines {
		fmt.Println(line)
	}
}

func fwCFStatus() {
	cfg := loadConfigLite()

	status := "DISABLED"
	if cfg.Cloudflare.Enabled {
		status = "ENABLED"
	}

	fmt.Printf("Cloudflare IP Whitelist\n")
	fmt.Printf("======================\n")
	fmt.Printf("Status:       %s\n", status)
	fmt.Printf("Refresh:      every %d hours\n", cfg.Cloudflare.RefreshHours)
	fmt.Printf("Ports:        TCP 80, 443\n")

	ipv4, ipv6 := firewall.LoadCFState(cfg.StatePath)
	refreshed := firewall.LoadCFRefreshTime(cfg.StatePath)

	if refreshed.IsZero() {
		fmt.Printf("Last Refresh: never\n")
	} else {
		ago := time.Since(refreshed).Truncate(time.Minute)
		fmt.Printf("Last Refresh: %s (%s ago)\n", refreshed.Format("2006-01-02 15:04:05"), ago)
	}

	fmt.Printf("IPv4 CIDRs:   %d\n", len(ipv4))
	fmt.Printf("IPv6 CIDRs:   %d\n", len(ipv6))

	if len(ipv4) > 0 {
		fmt.Printf("\nIPv4 Ranges:\n")
		for _, cidr := range ipv4 {
			fmt.Printf("  %s\n", cidr)
		}
	}
	if len(ipv6) > 0 {
		fmt.Printf("\nIPv6 Ranges:\n")
		for _, cidr := range ipv6 {
			fmt.Printf("  %s\n", cidr)
		}
	}
}

// errReasonLooksLikeFlag reports a reason argument that starts with a dash.
// The reason position is free text, so an unrecognised flag would otherwise be
// stored verbatim and the operator would believe it took effect.
var errReasonLooksLikeFlag = errors.New("reason argument looks like a flag")

// parseReason joins the trailing free-text reason, refusing anything that
// looks like a flag. A bare "-" is ordinary punctuation, not a flag.
func parseReason(args []string, fallback string) (string, error) {
	if len(args) == 0 {
		return fallback, nil
	}
	for _, arg := range args {
		if len(arg) > 1 && strings.HasPrefix(arg, "-") {
			return "", fmt.Errorf("%w: %s", errReasonLooksLikeFlag, arg)
		}
	}
	return strings.Join(args, " "), nil
}

// threatForgetOutput renders the daemon's reply. The daemon composes the
// wording (it is the side that knows what the record held); this keeps a
// usable line if an older daemon answers without one.
func threatForgetOutput(res control.ThreatForgetResult) string {
	if res.Message != "" {
		return res.Message
	}
	if res.Found {
		return fmt.Sprintf("Cleared local threat record for %s (was score %d/100, %d attack events)",
			res.IP, res.Score, res.Events)
	}
	return fmt.Sprintf("No local threat record for %s; nothing cleared", res.IP)
}

// fwForget clears an address's accumulated local threat score without
// whitelisting it. Needed when a detection bug attributed attacks to the
// wrong address: fixing the detection stops new events, but the accrued
// ones keep the address ranked as an attacker until the 90-day prune.
func fwForget() {
	args := fwArgs()
	if isHelpRequest(args) || len(args) < 1 {
		fmt.Println("Usage: csm firewall forget <ip>")
		fmt.Println()
		fmt.Println("Clears the IP's accumulated local threat score (attack database).")
		fmt.Println("Blocks, allow-list and whitelist entries are left untouched, so the")
		fmt.Println("address is scored again from scratch the next time it is seen.")
		if len(args) < 1 && !isHelpRequest(args) {
			os.Exit(1)
		}
		return
	}

	output, err := runThreatForget(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(output)
}

func runThreatForget(args []string) (string, error) {
	if len(args) != 1 {
		return "", fmt.Errorf("usage: csm firewall forget <ip>")
	}
	ip := args[0]
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("invalid IP address: %s", ip)
	}

	raw, err := sendControl(control.CmdThreatForget, control.FirewallIPArgs{IP: ip})
	if err != nil {
		return "", err
	}

	var res control.ThreatForgetResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("unexpected daemon reply: %w", err)
	}
	if res.IP == "" {
		res.IP = ip
	}
	return threatForgetOutput(res), nil
}

// runFirewallActions lists the durable actions recovery could not settle and
// records the outcome an operator established by hand. An uncertain action
// blocks every firewall mutation, so this is the way back to a working engine.
func runFirewallActions(args []string) (string, error) {
	if len(args) == 0 {
		raw, err := sendControl(control.CmdFirewallActions, nil)
		if err != nil {
			return "", err
		}
		var res control.FirewallListResult
		if err := json.Unmarshal(raw, &res); err != nil {
			return "", fmt.Errorf("unexpected daemon reply: %w", err)
		}
		return strings.Join(res.Lines, "\n"), nil
	}
	if args[0] != "resolve" {
		return "", fmt.Errorf("usage: csm firewall actions [resolve <id> applied|rejected [note]]")
	}
	if len(args) < 3 {
		return "", fmt.Errorf("usage: csm firewall actions resolve <id> applied|rejected [note]")
	}
	if args[2] != "applied" && args[2] != "rejected" {
		return "", fmt.Errorf("outcome must be applied or rejected, not %q", args[2])
	}
	raw, err := sendControl(control.CmdFirewallActionResolve, control.FirewallActionResolveArgs{
		ID: args[1], Outcome: args[2], Note: strings.Join(args[3:], " "),
	})
	if err != nil {
		return "", err
	}
	var res control.FirewallAckResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("unexpected daemon reply: %w", err)
	}
	return res.Message, nil
}

func fwActions() {
	out, err := runFirewallActions(fwArgs())
	if err != nil {
		fmt.Fprintf(os.Stderr, "csm: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(out)
}

// isHelpRequest reports whether the operator asked for usage rather than
// supplying arguments, so a subcommand answers with its own usage instead of
// trying to parse "--help" as an address.
func isHelpRequest(args []string) bool {
	if len(args) != 1 {
		return false
	}
	switch args[0] {
	case "-h", "--help", "help":
		return true
	}
	return false
}
