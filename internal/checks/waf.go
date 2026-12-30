package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// wafRulesAssembleRetryDelay is the wait between the first negative
// probe and the re-probe on cPanel+LiteSpeed hosts where cPanel's
// nightly modsec_assemble briefly leaves both `whmapi1
// modsec_get_configs` and the vendor dir empty while it rewrites the
// tree in place. Observed windows are <10s; 30s gives margin without
// meaningfully delaying the surrounding deep-scan tier. Tests override
// this to keep the suite fast.
var wafRulesAssembleRetryDelay = 30 * time.Second

// readErrorFunc receives the errors a helper would otherwise drop, for the
// caller that must know whether the answer is complete. Nil drops them.
type readErrorFunc func(error)

func (f readErrorFunc) report(err error) {
	if f != nil && err != nil {
		f(err)
	}
}

var errWHMRuleList = errors.New("WHM did not return the active rule list")

var errNoCommandOutput = errors.New("command timed out or printed nothing")

// runWHMAPI reports a call that failed or, because a timeout looks that way,
// printed nothing.
func runWHMAPI(onError readErrorFunc, args ...string) []byte {
	out, err := runCmd("whmapi1", args...)
	if err == nil && len(out) == 0 {
		err = errNoCommandOutput
	}
	if err == nil && !slices.Contains(args, "--output=json") && whmReportedFailure(out) {
		err = errors.New("WHM API request failed")
	}
	if err != nil {
		onError.report(err)
		return nil
	}
	return out
}

// CheckWAFStatus verifies that ModSecurity is loaded, the engine is in
// enforcement mode (not DetectionOnly), OWASP/Comodo rules are active,
// and rules are up to date.
func CheckWAFStatus(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
	var findings []alert.Finding
	dry, _ := ctx.Value(scanDryRunKey{}).(bool)
	manageHost := !dry && (cfg == nil || !cfg.ObserveMode())

	info := platform.Detect()

	// If there is no web server at all, WAF concerns don't apply to this host.
	if info.WebServer == platform.WSNone {
		return findings
	}

	// Vendor updates and installing CSM's own files are independent.
	// Both can wait behind a previous update, so read at the write.
	dir := scanSuppressionDir(cfg, st)
	mayChange := func(check string) bool {
		suppressed, err := state.SuppressedAt(dir, alert.Finding{Check: check})
		if err != nil {
			// WAF maintenance runs independently of general auto-response.
			if paused := scanSuppressionPause(ctx, dir, err); paused != nil {
				findings = append(findings, *paused)
			}
			return false
		}
		return !suppressed
	}
	mayDeploy := func() bool { return mayChange("waf_status") }

	// Everything read here belongs to root, so a file that is there and cannot
	// be read is a failed look, never a tenant's doing.
	onError := readErrorFunc(func(err error) { markScanReadError(ctx, "waf_status", err) })

	// Before the detection below, so rules left behind by an uninstalled
	// ModSecurity are gone when it looks. Only the daemon installs them.
	if r, ok := ctx.Value(modsecReloadContextKey{}).(*ModSecReloadReconciler); ok && manageHost {
		rulesFile := ""
		if cfg != nil {
			rulesFile = cfg.ModSec.RulesFile
		}
		if err := r.reconcileManaged(info, rulesFile, mayDeploy); err != nil && !errors.Is(err, errFileResponseSuppressed) {
			findings = append(findings, alert.Finding{
				Severity: alert.Warning,
				Check:    "waf_status",
				Message:  "CSM ModSecurity rules could not be installed",
				Details:  err.Error(),
			})
		}
	}
	modsecActive := modsecDetected(info, onError)

	if !modsecActive {
		findings = append(findings, alert.Finding{
			Severity: alert.Critical,
			Check:    "waf_status",
			Message:  "ModSecurity WAF is not active",
			Details:  wafInstallHint(info),
		})
		return findings // no point checking further
	}

	// --- Engine mode check ---
	switch checkEngineMode(info, onError) {
	case "off":
		f := alert.Finding{
			Severity: alert.Critical,
			Check:    "waf_status",
			Message:  "ModSecurity is switched off for the whole server",
			Details:  "SecRuleEngine is set to Off, so no request is inspected or logged. Change it to 'On' for enforcement.\nOn cPanel: WHM > Security Center > ModSecurity > Edit Global Directive",
		}
		if someSiteRunsEngine(info, onError) {
			f.Severity = alert.High
			f.Message = "ModSecurity is switched off except for sites that turn it on"
			f.Details = "The global SecRuleEngine is Off, so requests to every site without its own setting are neither inspected nor logged. Change it to 'On' for enforcement.\nOn cPanel: WHM > Security Center > ModSecurity > Edit Global Directive"
		}
		findings = append(findings, f)
	case "detectiononly":
		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "waf_detection_only",
			Message:  "ModSecurity is in DetectionOnly mode - attacks are logged but NOT blocked",
			Details:  "SecRuleEngine is set to DetectionOnly. Change to 'On' for enforcement:\nWHM > Security Center > ModSecurity > Edit Global Directive",
		})
	}

	// --- Rule vendor check ---
	ruleDirs := modsecRuleDirs(info)
	hasRules := probeWAFRules(info, ruleDirs, onError)

	// cPanel+LiteSpeed: cPanel's nightly modsec_assemble rewrites the
	// vendor tree in place, so for ~6-10s both `whmapi1
	// modsec_get_configs` and the vendor dir return empty. A production
	// false positive at 01:10:27 fired 6s after the rewrite. Re-probe
	// once after a short delay before alerting; on a host that really
	// has no rules, the re-probe is still negative and we alert in the
	// same scan, so this doesn't shift detection to the next deep tier.
	if !hasRules && info.IsCPanel() && info.WebServer == platform.WSLiteSpeed {
		select {
		case <-time.After(wafRulesAssembleRetryDelay):
		case <-ctx.Done():
			return findings
		}
		hasRules = probeWAFRules(info, ruleDirs, onError)
	}

	if !hasRules {
		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "waf_rules",
			Message:  "ModSecurity has no WAF rules loaded",
			Details:  wafRulesHint(info),
		})
	}

	// --- Rule age check + auto-update ---
	if hasRules {
		staleAge := checkRuleAge(info, ruleDirs, onError)
		if staleAge > 0 {
			// Attempt auto-update before alerting
			updated := false
			if info.IsCPanel() && manageHost {
				updated = autoUpdateWAFRules(func() bool { return mayChange("waf_rules_stale") })
			}
			if updated {
				// Re-check age after update
				staleAge = checkRuleAge(info, ruleDirs, onError)
			}
			if staleAge > 0 {
				findings = append(findings, alert.Finding{
					Severity: alert.Warning,
					Check:    "waf_rules_stale",
					Message:  fmt.Sprintf("ModSecurity rules last updated %d days ago - update recommended", staleAge),
					Details:  wafRulesStaleHint(info),
				})
			}
		}
	}

	// --- Virtual patch deployment ---
	// Only cPanel has the modsec user config dirs we write into.
	if info.IsCPanel() && manageHost {
		reloadCommand := ""
		if cfg != nil {
			reloadCommand = cfg.ModSec.ReloadCommand
		}
		// Hosts without a reload command are warned at daemon startup; a
		// finding here would repeat every scan with nothing CSM can verify.
		if err := deployAndReconcileModSec(ctx, reloadCommand, mayDeploy); err != nil {
			findings = append(findings, alert.Finding{
				Severity: alert.Warning,
				Check:    "waf_status",
				Message:  "CSM ModSecurity rule activation could not be confirmed",
				Details:  err.Error(),
			})
		}
	}

	// --- Disabled ModSecurity scopes ---
	// whmapi1 reports disabled *rules*, never a disabled engine, so this
	// reads the userdata and conf.d state that actually gates filtering.
	findings = append(findings, modsecDisabledFindings(info, onError)...)

	return findings
}

// probeWAFRules checks whether any WAF rule source -- cPanel's whmapi1
// active-config list or the on-disk vendor/CRS directories -- currently
// reports rules. Used by CheckWAFStatus directly and again on retry
// for the cPanel+LiteSpeed modsec_assemble race.
func probeWAFRules(info platform.Info, ruleDirs []string, onError readErrorFunc) bool {
	if info.IsCPanel() {
		if activeRules, ok := cPanelActiveRules(onError); ok {
			if activeRules.present {
				return true
			}
			// During LiteSpeed's modsec_assemble window, the WHM config
			// list and filesystem can become visible in either order. Keep
			// the existing filesystem backstop so either source can end the
			// retry without letting retired trees affect other cPanel hosts.
			if info.WebServer != platform.WSLiteSpeed {
				return false
			}
			return hasRuleArtifacts(ruleDirs, onError)
		}
		if out := runWHMAPI(onError, "modsec_get_vendors"); out != nil {
			outStr := string(out)
			if strings.Contains(outStr, "comodo") || strings.Contains(outStr, "owasp") ||
				strings.Contains(outStr, "OWASP") || strings.Contains(outStr, "Comodo") {
				return true
			}
		}
	}
	return hasRuleArtifacts(ruleDirs, onError)
}

// modsecDetected returns true if a ModSecurity module is loaded for the
// detected web server. It first consults the platform layer, then falls
// back to scanning config files.
func modsecDetected(info platform.Info, onError readErrorFunc) bool {
	// cPanel fast path
	if info.IsCPanel() {
		if out := runWHMAPI(onError, "modsec_is_installed"); out != nil &&
			strings.Contains(string(out), "installed: 1") {
			return true
		}
	}

	if modsecInConfigFiles(info, onError) {
		return true
	}
	// cPanel LiteSpeed also consumes the EA4 Apache configuration.
	if info.WebServer == platform.WSLiteSpeed && info.IsCPanel() {
		info.WebServer = platform.WSApache
		return modsecInConfigFiles(info, onError)
	}
	return false
}

func modsecInConfigFiles(info platform.Info, onError readErrorFunc) bool {
	for _, conf := range expandPathGlobs(modsecActivationCandidates(info), onError) {
		if filepath.Base(conf) == "csm-modsecurity.conf" {
			continue // CSM's own include does not turn ModSecurity on
		}
		data, err := osFS.ReadFile(conf)
		if err != nil {
			onError.report(err)
			continue
		}
		if modsecEnabledInConfig(info, string(data)) {
			return true
		}
	}
	return false
}

// modsecActivationCandidates returns the config files that can enable the
// ModSecurity module for the detected web server.
func modsecActivationCandidates(info platform.Info) []string {
	var paths []string
	switch info.WebServer {
	case platform.WSApache:
		root := info.ApacheCompatibleConfigDir()
		if root == "" {
			return nil
		}
		paths = append(paths, findWebServerConfigPath(info),
			filepath.Join(root, "httpd.conf"),
			filepath.Join(root, "apache2.conf"),
			filepath.Join(root, "modsec2.conf"),
		)
		// The cPanel compatibility path can be a symlink to EA4's
		// conf directory. Module snippets are siblings of its target.
		if info.IsCPanel() && filepath.Base(filepath.Clean(root)) == "conf" {
			if real, err := filepath.EvalSymlinks(root); err == nil {
				paths = append(paths, filepath.Join(filepath.Dir(real), "conf.modules.d", "*.conf"),
					filepath.Join(filepath.Dir(real), "conf.d", "*.conf"))
			}
		}
		paths = append(paths,
			filepath.Join(root, "conf.d", "modsec2.conf"),
			filepath.Join(root, "mods-enabled", "security2.conf"),
			filepath.Join(root, "conf-enabled", "security2.conf"),
			filepath.Join(root, "conf.d", "mod_security.conf"),
			filepath.Join(root, "conf.modules.d", "10-mod_security.conf"),
			filepath.Join(root, "conf.modules.d", "*.conf"),
			filepath.Join(root, "mods-enabled", "*.load"),
			filepath.Join(root, "conf.d", "*.conf"),
			filepath.Join(root, "mods-enabled", "*.conf"),
			filepath.Join(root, "conf-enabled", "*.conf"),
		)
	case platform.WSNginx:
		if info.NginxConfigDir != "" {
			paths = append(paths,
				filepath.Join(info.NginxConfigDir, "nginx.conf"),
				filepath.Join(info.NginxConfigDir, "conf.d", "*.conf"),
				filepath.Join(info.NginxConfigDir, "sites-enabled", "*"),
			)
		}
	case platform.WSLiteSpeed:
		paths = append(paths, platform.LiteSpeedConfigPath)
	}
	return paths
}

// modsecConfigCandidates returns the set of config files worth scanning
// for ModSecurity directives on the detected web server.
func modsecConfigCandidates(info platform.Info) []string {
	paths := append([]string(nil), modsecActivationCandidates(info)...)
	switch info.WebServer {
	case platform.WSNginx:
		if info.NginxConfigDir != "" {
			paths = append(paths,
				filepath.Join(info.NginxConfigDir, "modules-enabled", "*.conf"),
				filepath.Join(info.NginxConfigDir, "modsec", "main.conf"),
			)
		}
	case platform.WSLiteSpeed:
		paths = append(paths, "/usr/local/lsws/conf/modsec2.conf")
	}
	return paths
}

// modsecEnabledInConfig reports whether a directive in contents loads or runs
// ModSecurity. A path, an include or an <IfModule> that only names the module
// says nothing about whether the server has it.
func modsecEnabledInConfig(info platform.Info, contents string) bool {
	if info.WebServer == platform.WSLiteSpeed {
		contents = liteSpeedComments.ReplaceAllString(contents, "")
	}
	physical := strings.Split(contents, "\n")
	if info.WebServer != platform.WSNginx && info.WebServer != platform.WSLiteSpeed {
		for _, logical := range joinHtaccessContinuations(physical) {
			if apacheLineEnablesModsec(logical.text) {
				return true
			}
		}
		return false
	}
	for _, line := range physical {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if info.WebServer == platform.WSLiteSpeed {
			if liteSpeedModsec.MatchString(line) {
				return true
			}
			continue
		}
		if strings.HasPrefix(line, "modsecurity on") ||
			strings.HasPrefix(line, "modsecurity_rules ") ||
			strings.HasPrefix(line, "modsecurity_rules_file ") {
			return true
		}
	}
	return false
}

func apacheLineEnablesModsec(line string) bool {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return false
	}
	fields, _ := parseApacheDirectiveFields(line)
	if len(fields) < 2 {
		return false
	}
	switch strings.ToLower(fields[0]) {
	case "secruleengine":
		return true
	case "loadmodule":
		return strings.EqualFold(fields[1], "security2_module")
	}
	return false
}

var (
	liteSpeedComments = regexp.MustCompile(`(?s)<!--.*?(?:-->|$)`)
	liteSpeedModsec   = regexp.MustCompile(`(?:^(?:module\s+)?mod_?security(?:\s|$)|<(?:enable)?mod_?security(?:\s|>)|<name>\s*mod_?security\s*</name>)`)
)

func expandPathGlobs(paths []string, onError readErrorFunc) []string {
	var expanded []string
	seen := make(map[string]struct{})
	for _, candidate := range paths {
		matches := []string{candidate}
		if strings.ContainsAny(candidate, "*?[") {
			globbed, err := osFS.Glob(candidate)
			onError.report(err)
			if len(globbed) > 0 {
				matches = globbed
			}
		}
		for _, match := range matches {
			if _, ok := seen[match]; ok {
				continue
			}
			seen[match] = struct{}{}
			expanded = append(expanded, match)
		}
	}
	return expanded
}

// modsecRuleDirs delegates to the canonical helper in internal/modsec.
// Kept as a package-local thin wrapper because the existing waf check tests
// reference this name directly.
func modsecRuleDirs(info platform.Info) []string {
	return modsec.RuleDirs(info)
}

// wafInstallHint returns platform-specific install instructions.
func wafInstallHint(info platform.Info) string {
	switch {
	case info.IsCPanel():
		return "No ModSecurity module detected. Install: WHM > Security Center > ModSecurity"
	case info.WebServer == platform.WSNginx && info.IsDebianFamily():
		return "No ModSecurity module detected for Nginx.\nInstall: apt install libnginx-mod-http-modsecurity modsecurity-crs"
	case info.WebServer == platform.WSApache && info.IsDebianFamily():
		return "No ModSecurity module detected for Apache.\nInstall: apt install libapache2-mod-security2 modsecurity-crs && a2enmod security2"
	case info.WebServer == platform.WSApache && info.IsRHELFamily():
		return "No ModSecurity module detected for Apache.\nInstall (requires EPEL): dnf install -y epel-release && dnf install -y mod_security mod_security_crs && systemctl restart httpd"
	case info.WebServer == platform.WSNginx && info.IsRHELFamily():
		return "No ModSecurity module detected for Nginx.\nInstall (requires EPEL): dnf install -y epel-release && dnf install -y nginx-mod-http-modsecurity && systemctl restart nginx"
	}
	return "No ModSecurity module detected. The server has no web application firewall protecting against SQL injection, XSS, and other web attacks."
}

// wafRulesHint returns platform-specific rules-install instructions.
func wafRulesHint(info platform.Info) string {
	if info.IsCPanel() {
		return "ModSecurity is installed but has no OWASP or Comodo rules. Add rules: WHM > Security Center > ModSecurity Vendors"
	}
	if info.IsDebianFamily() {
		return "ModSecurity is installed but has no rules loaded. Install OWASP CRS: apt install modsecurity-crs"
	}
	if info.IsRHELFamily() {
		return "ModSecurity is installed but has no rules loaded. Install OWASP CRS: dnf install --enablerepo=epel modsecurity-crs"
	}
	return "ModSecurity is installed but has no rules loaded."
}

// wafRulesStaleHint returns platform-specific advice for updating stale
// ModSecurity vendor rules.
func wafRulesStaleHint(info platform.Info) string {
	if info.IsCPanel() {
		return "At least one vendor with active configuration files has not refreshed its rules in over a month. Inactive vendor trees are not counted. Check: WHM > Security Center > ModSecurity Vendors > Update"
	}
	if info.IsDebianFamily() {
		return "Vendor rules should be updated at least monthly. Update with: apt update && apt upgrade modsecurity-crs"
	}
	if info.IsRHELFamily() {
		return "Vendor rules should be updated at least monthly. Update with: dnf upgrade modsecurity-crs"
	}
	return "Vendor rules should be updated at least monthly."
}

// checkEngineMode determines the host-wide SecRuleEngine setting. On cPanel
// the generated configuration is authoritative: modsec2.conf turns the
// engine on and then includes modsec2.cpanel.conf (WHM "Edit Global
// Directive") and modsec2.user.conf, and Apache applies the last directive
// it parses, so the mode is whatever the last file in that chain says. A
// distro package's file is never consulted on cPanel: an inactive file
// reported as the host setting would manufacture a false unprotected
// Critical. Returns "on", "detectiononly", "off", or "" if unknown.
func checkEngineMode(info platform.Info, onError readErrorFunc) string {
	if info.IsCPanel() {
		return cPanelEngineMode(info, onError)
	}
	if mode := includedEngineMode(info, onError); mode != "" {
		return mode
	}

	configPaths := modsecConfigCandidates(info)
	// Also include the top-level modsecurity.conf installed by distro packages.
	configPaths = append(configPaths,
		"/etc/modsecurity/modsecurity.conf",
		"/etc/nginx/modsec/modsecurity.conf",
	)

	for _, path := range configPaths {
		if mode := engineModeInFile(path, onError); mode != "" {
			return mode
		}
	}
	return ""
}

// includedEngineMode reads the configuration from the main file of the web
// server and follows its includes, so that the last directive wins like it
// does for the server. It returns "" when that does not settle the mode.
func includedEngineMode(info platform.Info, onError readErrorFunc) string {
	server, _ := includedEngineRules(info, false, onError)
	mode, known, err := parseEngineDirectives(strings.NewReader(server))
	if err != nil || !known {
		return ""
	}
	return mode
}

// someSiteRunsEngine reports whether a site or path sets an engine mode of
// its own other than Off, which wins over the global one.
func someSiteRunsEngine(info platform.Info, onError readErrorFunc) bool {
	if info.IsCPanel() {
		// LiteSpeed and an Nginx front end leave the sites in Apache's files.
		info.WebServer = platform.WSApache
	}
	server, blocks := includedEngineRules(info, true, onError)
	if _, running, _, _ := parseEngineScopes(strings.NewReader(server)); running {
		return true
	}
	for _, block := range blocks {
		mode, known, err := parseEngineDirectives(strings.NewReader(block))
		if err == nil && known && engineRuns(mode) {
			return true
		}
	}
	return false
}

func engineRuns(mode string) bool { return mode == "on" || mode == "detectiononly" }

// includedEngineRules returns the configuration lines that decide the engine
// mode. With sites, blocks also holds those of each Nginx server and location
// block; a file many sites share is read once.
func includedEngineRules(info platform.Info, sites bool, onError readErrorFunc) (server string, blocks map[int]string) {
	in := reportingWebConfigInput{auditWebConfigInput{}, onError}
	deciding := func(lines []string) string {
		var rules strings.Builder
		for _, line := range lines {
			// Nothing else can decide the mode, and one unrelated line this parser
			// cannot read must not make the mode unknown.
			if strings.HasPrefix(strings.TrimSpace(line), "<") || strings.Contains(strings.ToLower(line), "secruleengine") {
				rules.WriteString(strings.TrimRight(line, "\r\n") + "\n")
			}
		}
		return rules.String()
	}
	trees := make(map[string]string)
	tree := func(path string) string {
		rules, read := trees[path]
		if !read {
			var lines []string
			for _, line := range assembleApacheConfigFrom(in, path).Lines {
				lines = append(lines, line.Text)
			}
			rules = deciding(lines)
			trees[path] = rules
		}
		return rules
	}
	switch info.WebServer {
	case platform.WSApache:
		if main := findWebServerConfigPath(info); main != "" {
			server = tree(main)
		}
	case platform.WSNginx:
		if info.NginxConfigDir == "" {
			return "", nil
		}
		blocks = make(map[int]string)
		directives, _ := nginxDirectivesFrom(in, filepath.Join(info.NginxConfigDir, "nginx.conf"))
		for _, d := range directives {
			// A server or location block decides for itself only.
			global := d.Context == "http"
			if !global && !sites || len(d.Args) != 1 {
				continue
			}
			var rules string
			switch d.Name {
			case "modsecurity_rules_file":
				path := d.Args[0]
				if !filepath.IsAbs(path) {
					path = filepath.Join(info.NginxConfigDir, path)
				}
				rules = tree(path)
			case "modsecurity_rules":
				rules = deciding(strings.Split(d.Args[0], "\n"))
			default:
				continue
			}
			if global {
				server += rules
			} else {
				blocks[d.ParentID] += rules
			}
		}
	}
	return server, blocks
}

// cPanelModsecEngineChain lists, in include order, the cPanel files that can
// set SecRuleEngine at server scope under the Apache-compatible config
// directory (cPanel + LiteSpeed reads the same tree through loadApacheConf).
// The modsec include directory is spelled both ways across EA4 and the
// older /usr/local/apache layout, and CSM already writes virtual patches to
// both, so each link tries every known spelling and uses the first that
// exists.
func cPanelModsecEngineChain(configDir string) [][]string {
	return [][]string{
		{filepath.Join(configDir, "conf.d", "modsec2.conf")},
		{
			filepath.Join(configDir, "conf.d", "modsec", "modsec2.cpanel.conf"),
			filepath.Join(configDir, "conf.d", "modsec2.cpanel.conf"),
			filepath.Join(configDir, "modsec2.cpanel.conf"),
		},
		{
			filepath.Join(configDir, "conf.d", "modsec", "modsec2.user.conf"),
			filepath.Join(configDir, "conf.d", "modsec2.user.conf"),
		},
	}
}

// cPanelEngineMode walks the include chain and returns the last engine
// directive. A chain file that exists but cannot be read, or that this
// parser cannot interpret authoritatively, makes the effective mode
// unknown: guessing from the files around it could hide a DetectionOnly
// set through WHM or report a stale On.
func cPanelEngineMode(info platform.Info, onError readErrorFunc) string {
	configDir := filepath.Clean(info.ApacheCompatibleConfigDir())
	if configDir == "." || configDir == string(filepath.Separator) {
		return ""
	}
	mode := ""
	for _, spellings := range cPanelModsecEngineChain(configDir) {
		for _, path := range spellings {
			m, known, err := engineDirectiveInFile(path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				onError.report(err)
				return ""
			}
			if !known {
				return ""
			}
			if m != "" {
				mode = m
			}
			// The first spelling that exists is the file Apache reads.
			break
		}
	}
	return mode
}

// engineModeInFile is the distro-package form of engineDirectiveInFile: a
// missing, unreadable or ambiguous file simply yields unknown.
func engineModeInFile(path string, onError readErrorFunc) string {
	mode, known, err := engineDirectiveInFile(path)
	onError.report(err)
	if err != nil || !known {
		return ""
	}
	return mode
}

// lastEngineDirective returns the last server-scope SecRuleEngine value
// Apache would apply from path, or "" when the file is missing or cannot be
// interpreted authoritatively.
func lastEngineDirective(path string) string {
	mode, known := readLastEngineDirective(path)
	if !known {
		return ""
	}
	return mode
}

// readLastEngineDirective also reports whether the file was interpreted
// authoritatively. A missing optional include has no effect, but an
// unreadable or ambiguous later include must invalidate an earlier mode
// instead of silently preserving it.
func readLastEngineDirective(path string) (string, bool) {
	mode, known, err := engineDirectiveInFile(path)
	if err != nil {
		return "", errors.Is(err, os.ErrNotExist)
	}
	return mode, known
}

// engineDirectiveInFile opens path and returns the last server-scope
// SecRuleEngine value Apache would apply from it, lower-cased. known is
// false when the file could not be interpreted authoritatively; err carries
// the open or read failure so callers can tell a missing file from an
// unreadable one.
func engineDirectiveInFile(path string) (mode string, known bool, err error) {
	f, err := osFS.Open(path)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = f.Close() }()
	mode, known, err = parseEngineDirectives(f)
	return mode, known, err
}

// parseEngineDirectives scans Apache configuration text for the last
// server-scope SecRuleEngine directive. The cPanel wrapper commonly places
// the directive inside a positive mod_security2 IfModule block. A directive
// in an unrelated IfModule, in a request or virtual-host container, or in a
// runtime-conditional container makes the effective mode unknown because
// this parser cannot know which other Apache modules or defines are live.
func parseEngineDirectives(r io.Reader) (mode string, known bool, err error) {
	mode, _, known, err = parseEngineScopes(r)
	return mode, known, err
}

// parseEngineScopes also reports whether a narrower scope, such as a virtual
// host, ends up with a mode other than Off. A condition it cannot judge
// counts as met there.
func parseEngineScopes(r io.Reader) (mode string, scopeRuns, known bool, err error) {
	type container struct {
		scoped      bool
		engine      string
		name        string
		active      bool
		activeKnown bool
		serverScope bool
	}
	var stack []container
	active, activeKnown, serverScope := true, true, true
	valid := true
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(stripApacheComment(scanner.Text()))
		if line == "" {
			continue
		}
		tag, isContainer, tagValid := parseApacheContainerTag(line)
		if isContainer {
			if !tagValid {
				valid = false
				continue
			}
			if tag.closing {
				if len(stack) == 0 || !strings.EqualFold(stack[len(stack)-1].name, tag.name) {
					valid = false
					continue
				}
				scopeRuns = scopeRuns || engineRuns(stack[len(stack)-1].engine)
				stack = stack[:len(stack)-1]
				active, activeKnown, serverScope = true, true, true
				if len(stack) > 0 {
					active = stack[len(stack)-1].active
					activeKnown = stack[len(stack)-1].activeKnown
					serverScope = stack[len(stack)-1].serverScope
				}
				continue
			}

			next := container{name: tag.name, active: active, activeKnown: activeKnown, serverScope: serverScope}
			switch {
			case strings.EqualFold(tag.name, "IfModule"):
				condition, condKnown := activeModSecurityIfModule(tag.label)
				switch {
				case activeKnown && !active:
					// An inactive parent keeps every nested directive inactive.
				case condKnown && !condition:
					next.active = false
					next.activeKnown = true
				case condKnown:
					next.activeKnown = activeKnown
				case activeKnown:
					next.active = false
					next.activeKnown = false
				default:
					next.active = false
				}
			case apacheEngineScopedContainer(tag.name):
				// A directive in a request or virtual-host context does not
				// define the server-wide engine mode.
				next.serverScope, next.scoped = false, true
			case activeKnown && active:
				// IfDefine, IfVersion, IfFile and expression containers keep
				// server scope but depend on runtime state unavailable here.
				next.active = false
				next.activeKnown = false
			}
			stack = append(stack, next)
			active, activeKnown, serverScope = next.active, next.activeKnown, next.serverScope
			continue
		}
		fields, fieldsValid := parseApacheDirectiveFields(line)
		if !fieldsValid {
			valid = false
			continue
		}
		if len(fields) == 0 || !strings.EqualFold(fields[0], "SecRuleEngine") {
			continue
		}
		if !serverScope {
			if len(fields) == 2 && (active || !activeKnown) {
				for i := len(stack) - 1; i >= 0; i-- {
					if stack[i].scoped {
						stack[i].engine = strings.ToLower(fields[1])
						break
					}
				}
			}
			continue
		}
		if !activeKnown {
			valid = false
			continue
		}
		if !active {
			continue
		}
		if len(fields) != 2 {
			valid = false
			continue
		}
		switch value := strings.ToLower(fields[1]); value {
		case "on", "off", "detectiononly":
			mode = value
		default:
			valid = false
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return "", scopeRuns, false, scanErr
	}
	if len(stack) != 0 || !valid {
		return "", scopeRuns, false, nil
	}
	return mode, scopeRuns, true, nil
}

func apacheEngineScopedContainer(name string) bool {
	switch strings.ToLower(name) {
	case "virtualhost", "directory", "directorymatch", "files", "filesmatch",
		"location", "locationmatch", "proxy", "limit", "limitexcept":
		return true
	default:
		return false
	}
}

func activeModSecurityIfModule(label string) (active, known bool) {
	fields, valid := parseApacheDirectiveFields(label)
	if !valid || len(fields) != 2 {
		return false, false
	}
	module := strings.ToLower(fields[1])
	negated := strings.HasPrefix(module, "!")
	module = strings.TrimPrefix(module, "!")
	switch module {
	case "mod_security2.c", "security2_module":
		return !negated, true
	default:
		return false, false
	}
}

// checkRuleAge returns the age of the rules that protect the host, or 0 when
// they were refreshed within the last 30 days.
//
// cPanel retains inactive vendor trees indefinitely, so its active-config API
// narrows the scan to loaded vendor paths. The newest artifact in each loaded
// vendor tree is its refresh time; the least recently refreshed loaded vendor
// decides the reported age. On other platforms, and when the API is
// unavailable, retaining the former oldest-file behavior is conservative: a
// fresh candidate tree that is not loaded must not hide stale rules in use.
func checkRuleAge(info platform.Info, ruleDirs []string, onError readErrorFunc) int {
	artifactMtime := oldestRuleArtifact
	if info.IsCPanel() {
		activeRules, ok := cPanelActiveRules(onError)
		if ok {
			if !activeRules.present || len(activeRules.vendorDirs) == 0 {
				return 0
			}
			ruleDirs = activeRules.vendorDirs
			artifactMtime = oldestRulesetRefresh
		}
	}

	mtime, found := artifactMtime(ruleDirs, onError)
	if !found {
		return 0
	}

	age := int(time.Since(mtime).Hours() / 24)
	if age > 30 {
		return age
	}
	return 0
}

func hasRuleArtifacts(ruleDirs []string, onError readErrorFunc) bool {
	_, found := newestRuleArtifact(ruleDirs, onError)
	return found
}

type cPanelModSecVendor struct {
	Path     string `json:"path"`
	VendorID string `json:"vendor_id"`
}

type cPanelModSecVendorsResponse struct {
	Data struct {
		Vendors []cPanelModSecVendor `json:"vendors"`
	} `json:"data"`
	Metadata struct {
		Result int `json:"result"`
	} `json:"metadata"`
}

type cPanelModSecConfig struct {
	Active   int    `json:"active"`
	VendorID string `json:"vendor_id"`
}

type cPanelModSecConfigsResponse struct {
	Data struct {
		Configs []cPanelModSecConfig `json:"configs"`
	} `json:"data"`
	Metadata struct {
		Result int `json:"result"`
	} `json:"metadata"`
}

type cPanelActiveRuleState struct {
	present    bool
	vendorDirs []string
}

// cPanelActiveRules maps configuration files that WHM reports as active back
// to their vendor trees. Vendor-wide enabled state is insufficient because
// cPanel permits individual files to override it in either direction. The
// boolean is false when WHM cannot provide an authoritative mapping, in which
// case callers retain conservative filesystem behavior.
func cPanelActiveRules(onError readErrorFunc) (cPanelActiveRuleState, bool) {
	out := runWHMAPI(onError, "modsec_get_configs", "--output=json")
	if len(out) == 0 {
		return cPanelActiveRuleState{}, false
	}
	invalid := func() (cPanelActiveRuleState, bool) {
		onError.report(errWHMRuleList)
		return cPanelActiveRuleState{}, false
	}
	var configsResponse cPanelModSecConfigsResponse
	if json.Unmarshal(out, &configsResponse) != nil || configsResponse.Metadata.Result != 1 || configsResponse.Data.Configs == nil {
		return invalid()
	}

	activeVendorIDs := make(map[string]struct{})
	activeRules := cPanelActiveRuleState{}
	for _, config := range configsResponse.Data.Configs {
		if config.Active != 1 {
			continue
		}
		activeRules.present = true
		if config.VendorID != "" {
			activeVendorIDs[config.VendorID] = struct{}{}
		}
	}
	if len(activeVendorIDs) == 0 {
		return activeRules, true
	}

	out = runWHMAPI(onError, "modsec_get_vendors", "--output=json")
	if len(out) == 0 {
		return cPanelActiveRuleState{}, false
	}
	var vendorsResponse cPanelModSecVendorsResponse
	if json.Unmarshal(out, &vendorsResponse) != nil || vendorsResponse.Metadata.Result != 1 || vendorsResponse.Data.Vendors == nil {
		return invalid()
	}

	seen := make(map[string]struct{})
	for _, vendor := range vendorsResponse.Data.Vendors {
		if _, active := activeVendorIDs[vendor.VendorID]; !active {
			continue
		}
		if vendor.Path == "" || !filepath.IsAbs(vendor.Path) {
			return invalid()
		}
		path := filepath.Clean(vendor.Path)
		if path == string(filepath.Separator) {
			return invalid()
		}
		if _, exists := seen[path]; exists {
			delete(activeVendorIDs, vendor.VendorID)
			continue
		}
		seen[path] = struct{}{}
		delete(activeVendorIDs, vendor.VendorID)
		activeRules.vendorDirs = append(activeRules.vendorDirs, path)
	}
	if len(activeVendorIDs) != 0 {
		return invalid()
	}
	return activeRules, true
}

// oldestRulesetRefresh treats each directory as one ruleset. Files within a
// ruleset are not all rewritten by every update, so its newest artifact is the
// useful refresh signal. Every loaded ruleset must stay current, making the
// oldest of those per-directory refresh times the value to check.
func oldestRulesetRefresh(ruleDirs []string, onError readErrorFunc) (time.Time, bool) {
	var oldest time.Time
	found := false
	for _, dir := range ruleDirs {
		newest, ok := newestRuleArtifact([]string{dir}, onError)
		if !ok {
			continue
		}
		if !found || newest.Before(oldest) {
			oldest = newest
			found = true
		}
	}
	return oldest, found
}

func newestRuleArtifact(ruleDirs []string, onError readErrorFunc) (time.Time, bool) {
	return ruleArtifactMtime(ruleDirs, onError, func(candidate, current time.Time) bool {
		return candidate.After(current)
	})
}

func oldestRuleArtifact(ruleDirs []string, onError readErrorFunc) (time.Time, bool) {
	return ruleArtifactMtime(ruleDirs, onError, func(candidate, current time.Time) bool {
		return candidate.Before(current)
	})
}

func ruleArtifactMtime(ruleDirs []string, onError readErrorFunc, replace func(time.Time, time.Time) bool) (time.Time, bool) {
	var selected time.Time
	found := false
	pending := append([]string(nil), ruleDirs...)
	visited := make(map[string]struct{})
	for len(pending) > 0 {
		dir := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		dir = filepath.Clean(dir)
		if _, seen := visited[dir]; seen {
			continue
		}
		visited[dir] = struct{}{}
		entries, err := osFS.ReadDir(dir)
		onError.report(err)
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			if entry.IsDir() {
				pending = append(pending, path)
				continue
			}
			if !isRuleArtifact(entry.Name()) {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				onError.report(err)
				continue
			}
			if !found || replace(info.ModTime(), selected) {
				selected = info.ModTime()
				found = true
			}
		}
	}
	return selected, found
}

// isRuleArtifact reports whether a filename looks like a ModSecurity rule
// or data artifact (.conf, .data, .rules) so unrelated files like README
// or LICENSE don't dominate the age calculation.
func isRuleArtifact(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ".conf") ||
		strings.HasSuffix(name, ".data") ||
		strings.HasSuffix(name, ".rules")
}

// Markers delimiting the CSM-managed section inside modsec2.user.conf.
// That file is shared with operator-maintained rules (Host-scoped
// ctl:ruleRemoveById exclusions and the like), so CSM may only ever
// rewrite the bytes between these two lines. vpLegacyMarker is the header
// comment of the rules file itself, which is all that pre-delimiter CSM
// versions wrote; it locates those deployments for upgrade.
const (
	vpBeginMarker            = "# BEGIN CSM Custom ModSecurity Rules (managed by CSM - do not edit inside this block)"
	vpEndMarker              = "# END CSM Custom ModSecurity Rules"
	vpLegacyMarker           = "# CSM Custom ModSecurity Rules"
	vpOverridesIncludeMarker = "# CSM overrides - managed by CSM rule management"
)

// deployVirtualPatches ensures CSM's custom ModSec rules are installed.
// These provide virtual patches for known WordPress CVEs.
//
// The destination is shared with operator rules, so CSM only ever creates
// or rewrites its own marker-delimited section; every byte outside the
// section is preserved verbatim.
func deployVirtualPatches(mayDeploy func() bool) {
	srcData, err := osFS.ReadFile(modsecRulesPath)
	if err != nil {
		return // no custom rules to deploy
	}
	deployModSecUserConf(vpDestPaths, srcData, mayDeploy)
}

// MergeModSecUserConfSection merges CSM's ModSecurity rules payload into
// the current contents of a modsec2.user.conf, confining CSM to its
// marker-delimited section so operator-maintained rules outside the
// section survive every deploy. DeployModSecUserConf is the only writer.
//
// existing is the current file contents (nil for a missing file). merged
// is only meaningful when changed is true; changed=false means the file
// already carries the wanted section and must not be rewritten.
func MergeModSecUserConfSection(existing, srcData []byte) (merged []byte, changed bool) {
	merged, upToDate := mergeVPSection(existing, buildVPSection(srcData))
	return merged, !upToDate
}

// RemoveModSecUserConfSections removes only content owned by CSM from the
// shared ModSecurity user configuration. Operator bytes outside the exact CSM
// marker lines are preserved.
func RemoveModSecUserConfSections(existing []byte) (cleaned []byte, changed bool) {
	cleaned = existing
	for {
		if begin, _, ok := markerLineBounds(cleaned, vpBeginMarker); ok {
			end := vpSectionEnd(cleaned[begin:])
			if end < 0 {
				end = vpBlockEndBeforePreservedTail(cleaned, begin) - begin
			}
			cleaned = removeByteRange(cleaned, begin, begin+end)
			changed = true
			continue
		}
		if legacy, _, ok := markerLineBounds(cleaned, vpLegacyMarker); ok {
			end := vpBlockEndBeforePreservedTail(cleaned, legacy)
			cleaned = removeByteRange(cleaned, legacy, end)
			changed = true
			continue
		}
		break
	}

	for {
		markerStart, markerEnd, ok := markerLineBounds(cleaned, vpOverridesIncludeMarker)
		if !ok {
			break
		}
		removeEnd := markerEnd
		if includeEnd := nextLineEnd(cleaned, markerEnd); includeEnd > markerEnd {
			line := bytes.TrimSpace(cleaned[markerEnd:includeEnd])
			if bytes.HasPrefix(line, []byte("Include ")) && bytes.Contains(line, []byte("modsec2.csm-overrides.conf")) {
				removeEnd = includeEnd
			}
		}
		cleaned = removeByteRange(cleaned, markerStart, removeEnd)
		changed = true
	}
	return cleaned, changed
}

func removeByteRange(data []byte, start, end int) []byte {
	out := make([]byte, 0, len(data)-(end-start))
	out = append(out, data[:start]...)
	return append(out, data[end:]...)
}

func nextLineEnd(data []byte, start int) int {
	if start >= len(data) {
		return start
	}
	if offset := bytes.IndexByte(data[start:], '\n'); offset >= 0 {
		return start + offset + 1
	}
	return len(data)
}

// buildVPSection wraps the rules payload in the begin/end marker lines.
// The result is deterministic for a given payload so later cycles can
// recognize an up-to-date section by byte comparison.
func buildVPSection(srcData []byte) []byte {
	section := make([]byte, 0, len(vpBeginMarker)+len(srcData)+len(vpEndMarker)+3)
	section = append(section, vpBeginMarker...)
	section = append(section, '\n')
	section = append(section, srcData...)
	if len(srcData) > 0 && srcData[len(srcData)-1] != '\n' {
		section = append(section, '\n')
	}
	section = append(section, vpEndMarker...)
	section = append(section, '\n')
	return section
}

// mergeVPSection computes the new content for a modsec user conf so that
// it carries exactly one copy of the CSM section while every byte outside
// the section stays untouched. upToDate reports that the file already
// holds the wanted section and no write is needed.
func mergeVPSection(existing, section []byte) (merged []byte, upToDate bool) {
	if len(existing) == 0 {
		return section, false
	}

	if begin, _, ok := markerLineBounds(existing, vpBeginMarker); ok {
		if end := vpSectionEnd(existing[begin:]); end >= 0 {
			if bytes.Equal(existing[begin:begin+end], section) {
				return nil, true
			}
			merged = append(merged, existing[:begin]...)
			merged = append(merged, section...)
			merged = append(merged, existing[begin+end:]...)
			return merged, false
		}

		// A begin marker without an end marker is a malformed CSM block.
		// Replace from the exact begin line so the next cycle is delimited
		// again instead of falling through to the legacy header inside it.
		blockEnd := vpBlockEndBeforePreservedTail(existing, begin)
		merged = append(merged, existing[:begin]...)
		merged = append(merged, section...)
		merged = append(merged, existing[blockEnd:]...)
		return merged, false
	}

	if legacy, _, ok := markerLineBounds(existing, vpLegacyMarker); ok {
		// Pre-delimiter CSM versions appended the raw rules file, so the
		// CSM content starts at this exact header line. Installer and
		// daemon deploys appended the overrides Include after the raw
		// rules, so preserve that tail when it is present.
		legacyEnd := vpBlockEndBeforePreservedTail(existing, legacy)
		merged = append(merged, existing[:legacy]...)
		merged = append(merged, section...)
		merged = append(merged, existing[legacyEnd:]...)
		return merged, false
	}

	// Operator-only file: append the section, separated by one blank
	// line, keeping the existing bytes exactly as they are.
	merged = append(merged, existing...)
	if existing[len(existing)-1] != '\n' {
		merged = append(merged, '\n')
	}
	merged = append(merged, '\n')
	merged = append(merged, section...)
	return merged, false
}

func vpBlockEndBeforePreservedTail(existing []byte, blockStart int) int {
	blockEnd := len(existing)
	if tail, _, ok := markerLineBounds(existing[blockStart:], vpOverridesIncludeMarker); ok && tail > 0 {
		blockEnd = blockStart + tail
		if existing[blockEnd-1] == '\n' {
			blockEnd--
		}
	}
	return blockEnd
}

// markerLineBounds returns the start offset and end offset (including the
// trailing newline when present) for an exact marker line. Matching the
// whole line keeps operator comments that merely mention marker text from
// being treated as CSM-owned content.
func markerLineBounds(data []byte, marker string) (start, end int, ok bool) {
	markerBytes := []byte(marker)
	for start < len(data) {
		lineEnd := bytes.IndexByte(data[start:], '\n')
		end = len(data)
		next := len(data)
		if lineEnd >= 0 {
			end = start + lineEnd
			next = end + 1
		}
		line := data[start:end]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if bytes.Equal(line, markerBytes) {
			return start, next, true
		}
		start = next
	}
	return 0, 0, false
}

// vpSectionEnd returns the offset just past the end-marker line (its
// trailing newline included when present), or -1 when there is no end
// marker. data must start at the section's begin line.
func vpSectionEnd(data []byte) int {
	if _, end, ok := markerLineBounds(data, vpEndMarker); ok {
		return end
	}
	return -1
}

// autoUpdateWAFRules triggers ModSecurity vendor rule updates via whmapi1.
// Returns true if an update was successfully triggered.
func autoUpdateWAFRules(mayUpdate func() bool) bool {
	// Get installed vendors
	out, err := runCmd("whmapi1", "modsec_get_vendors")
	if err != nil || out == nil {
		return false
	}

	// Parse vendor IDs from output (look for "vendor_id:" lines)
	var vendors []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "vendor_id:") || strings.HasPrefix(line, "id:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				vid := strings.TrimSpace(parts[1])
				if vid != "" {
					vendors = append(vendors, vid)
				}
			}
		}
	}

	if len(vendors) == 0 {
		return false
	}

	// Update each vendor
	updated := false
	for _, vid := range vendors {
		if !mayUpdate() {
			break
		}
		out, err := runCmd("whmapi1", "modsec_update_vendor", fmt.Sprintf("vendor_id=%s", vid))
		if err == nil && out != nil && strings.Contains(string(out), "result: 1") {
			fmt.Fprintf(os.Stderr, "[%s] WAF auto-update: vendor %s updated successfully\n",
				time.Now().Format("2006-01-02 15:04:05"), vid)
			updated = true
		}
	}

	return updated
}

// CheckModSecAuditLog parses the ModSecurity audit log for blocked attacks.
// High-volume attackers are reported for potential auto-blocking.
func CheckModSecAuditLog(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	var findings []alert.Finding

	logPaths := modsecAuditLogPaths()
	if len(logPaths) == 0 {
		return nil
	}

	var blocked map[string]int
	var newest map[string]scanRecord
	for _, path := range logPaths {
		var nonempty bool
		blocked, newest, nonempty = readModSecDenials(ctx, path, modsecAuditIsErrorLog(path, cfg))
		if nonempty {
			break
		}
	}
	if len(blocked) == 0 {
		return nil
	}
	// A trusted proxy's address stands for every visitor behind it.
	for ip := range blocked {
		if isInfraIP(ip, cfg.InfraIPs) || !wafAttackerIsReportable(ip) || IsTrustedProxy(ip, cfg) {
			delete(blocked, ip)
		}
	}

	// Alert on high-volume attackers (auto-block integration via check name)
	for ip, count := range blocked {
		if count >= 20 {
			f := alert.Finding{
				Severity: alert.High,
				Check:    "waf_attack_blocked",
				SourceIP: ip,
				Message:  fmt.Sprintf("WAF blocking high-volume attacker: %s (%d blocked requests)", ip, count),
				Details:  wafBlockAdvice(ip, count),
				// The audit record names the connecting client.
				Attribution: admission.AttributionHTTPPeer,
			}
			newest[ip].stamp(&f, ProducerModSecAuditScan)
			findings = append(findings, f)
		}
	}

	return findings
}

// wafAttackerIsReportable reports whether a ModSecurity denial count belongs
// to an address worth telling the operator about.
//
// The control panel proxies its own traffic over loopback and, on cPanel,
// through the machine's public address rather than 127.0.0.1, so denials
// attributed to either accumulate on any busy host. Reporting those as a
// high-volume attacker and advising a permanent block points the operator at
// their own machine -- and the firewall's local-address guard excludes
// loopback, so the block is accepted rather than refused.
//
// A lookup failure fails open: a real attacker must never be suppressed by a
// transient syscall error. Loopback is decided without the lookup.
func wafAttackerIsReportable(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	if parsed.IsLoopback() || parsed.IsUnspecified() {
		return false
	}
	return !netutil.IsHostAddress(ip)
}

// wafBlockAdvice is the operator guidance attached to a WAF attacker finding.
func wafBlockAdvice(ip string, count int) string {
	details := fmt.Sprintf("IP %s has been blocked %d times by ModSecurity.", ip, count)
	// The firewall refuses link-local blocks, so advising one sends the
	// operator to an action that cannot succeed.
	if parsed := net.ParseIP(ip); parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() {
		return details + " Review the source of this link-local traffic; CSM does not block link-local addresses."
	}
	return details + " Consider permanent block via CSM."
}

// modsecAuditLogPaths yields the audit log candidates; a seam for tests.
var modsecAuditLogPaths = func() []string { return platform.Detect().ModSecAuditLogPaths }

// modsecAuditTailLines bounds the recent window used for denial counts.
// The serial format spends ten or more lines per transaction, so 200 lines
// could never hold the 20 denials the threshold asks for.
const modsecAuditTailLines = 4000

// modsecSectionBoundary parses a serial-format "--<id>-<letter>--" line.
func modsecSectionBoundary(line string) (id string, section byte, ok bool) {
	line = strings.TrimSpace(line)
	if len(line) < 7 || !strings.HasPrefix(line, "--") || !strings.HasSuffix(line, "--") {
		return "", 0, false
	}
	body := line[2 : len(line)-2]
	dash := strings.LastIndexByte(body, '-')
	if dash <= 0 || dash != len(body)-2 {
		return "", 0, false
	}
	section = body[dash+1]
	if section < 'A' || section > 'Z' {
		return "", 0, false
	}
	return body[:dash], section, true
}

// modsecAuditHeaderTime reads the time the server wrote at the start of an
// A-section header; zero when it has none.
func modsecAuditHeaderTime(line string) time.Time {
	fields := strings.Fields(line)
	if len(fields) != 7 || !strings.HasPrefix(fields[0], "[") || !strings.HasSuffix(fields[1], "]") {
		return time.Time{}
	}
	for _, i := range []int{3, 5} {
		address := fields[i]
		if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
			address = address[1 : len(address)-1]
		}
		if net.ParseIP(address) == nil {
			return time.Time{}
		}
	}
	for _, i := range []int{4, 6} {
		if _, err := strconv.ParseUint(fields[i], 10, 16); err != nil {
			return time.Time{}
		}
	}
	return modsecAuditTime(fields[0][1:] + " " + strings.TrimSuffix(fields[1], "]"))
}

// modsecAuditClientIP reads the client address from an A-section header:
// "[timestamp] uniqueid client-ip client-port server-ip server-port".
func modsecAuditClientIP(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 5 || !strings.HasPrefix(fields[0], "[") {
		return ""
	}
	clientIP := strings.Trim(fields[3], "[]")
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return ""
	}
	return ip.String()
}
