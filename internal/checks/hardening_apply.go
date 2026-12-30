package checks

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/store"
)

// Hardening apply: the operator picks a section (category) of the hardening
// page and CSM applies the checks in it that have a safe, mechanical fix.
// Fixes that can lock the operator out (SSH port, password auth, root login),
// break sites (disable_functions, allow_url_fopen), or need a judgement call
// (swap size, firewall policy, mail forwarders) stay manual and keep only
// their Fix text.

// Paths the fixers write. Package variables so tests can redirect them.
var (
	hardeningSysctlConfPath  = "/etc/sysctl.d/99-zz-csm-hardening.conf"
	hardeningProcSys         = "/proc/sys"
	hardeningCPUpdateConf    = "/etc/cpupdate.conf"
	hardeningCompilerPath    = "/usr/bin/cc"
	hardeningCompilersScript = "/scripts/compilers"
	hardeningShadowPath      = "/etc/shadow"
	hardeningPHPFPMRestart   = "/scripts/restartsrv_apache_php_fpm"
	// LiteSpeed restarts its detached lsphp processes when this file appears.
	hardeningLSWSCtrl           = "/usr/local/lsws/bin/lswsctrl"
	hardeningLSPHPRestartMarker = platform.LiteSpeedPHPRestartMarker
	hardeningTmpDirs            = map[string]string{
		"os_tmp_permissions":     "/tmp",
		"os_var_tmp_permissions": "/var/tmp",
	}
)

// hardeningReloadApache reloads a running Apache and retires mod_lsapi's PHP
// workers. It reports whether Apache was reloaded. Tests replace it.
var hardeningReloadApache = func() (bool, error) { return webserver.ReloadApache(platform.Detect()) }

// hardeningPHPIniName sorts after the stock scan-dir files, so its values
// win over anything earlier in the directory.
const hardeningPHPIniName = "zz-csm-hardening.ini"

// The cp_updates fix sets this key in hardeningCPUpdateConf.
const cpUpdatesKey, cpUpdatesValue = "UPDATES", "daily"

// hardeningApplyTimeout bounds each command a fixer runs.
const hardeningApplyTimeout = 60 * time.Second

const (
	sshdBlockBegin = "# BEGIN CSM hardening (managed by csm; applied from the hardening page)"
	sshdBlockEnd   = "# END CSM hardening"
	sshdDisabledBy = "# Disabled by CSM hardening: "
)

// The first line of each drop-in CSM creates.
const (
	sysctlDropInHeader = "# Managed by CSM: sysctl values applied from the hardening page."
	phpDropInHeader    = "; Managed by CSM: PHP settings applied from the hardening page."
)

// HardeningFixResult is the outcome of applying one check, or of undoing it.
type HardeningFixResult struct {
	Name            string `json:"name"`
	Title           string `json:"title"`
	Status          string `json:"status"` // applied, failed or skipped; undone, refused or failed for an undo
	Message         string `json:"message"`
	RulesUnreadable bool   `json:"rules_unreadable,omitempty"`
}

// HardeningCategories lists the sections of the hardening report.
var HardeningCategories = []string{"ssh", "php", "webserver", "mail", "cpanel", "os", "firewall"}

type keyValue struct{ key, value string }

var sshFixDirectives = map[string]keyValue{
	"ssh_max_auth_tries": {"MaxAuthTries", "4"},
	"ssh_x11_forwarding": {"X11Forwarding", "no"},
	"ssh_use_dns":        {"UseDNS", "no"},
}

var sysctlFixes = map[string]keyValue{
	"os_sysctl_syncookies":     {"net.ipv4.tcp_syncookies", "1"},
	"os_sysctl_aslr":           {"kernel.randomize_va_space", "2"},
	"os_sysctl_rp_filter":      {"net.ipv4.conf.all.rp_filter", "1"},
	"os_sysctl_icmp_broadcast": {"net.ipv4.icmp_echo_ignore_broadcasts", "1"},
	"os_sysctl_symlinks":       {"fs.protected_symlinks", "1"},
	"os_sysctl_hardlinks":      {"fs.protected_hardlinks", "1"},
	"cl_symlink_protection":    {"fs.enforce_symlinksifowner", "1"},
	"cl_proc_virtualization":   {"fs.proc_can_see_other_uid", "0"},
}

var cpTweakFixes = map[string]keyValue{
	"cp_ssl_only":           {"alwaysredirecttossl", "1"},
	"cp_boxtrapper":         {"skipboxtrapper", "1"},
	"cp_password_reset":     {"resetpass", "0"},
	"cp_password_reset_sub": {"resetpass_sub", "0"},
	"cp_email_passwords":    {"emailpasswords", "0"},
	"cp_cookie_validation":  {"cookieipvalidation", "strict"},
	"cp_remote_domains":     {"allowremotedomains", "0"},
	"cp_core_dumps":         {"coredump", "0"},
	"cp_nobodyspam":         {"nobodyspam", "1"},
	"cp_max_emails_hour":    {"maxemailsperhour", "200"},
}

// phpOffFixes maps a PHP check name prefix to the ini key it turns off.
var phpOffFixes = []keyValue{
	{"php_expose_", "expose_php"},
	{"php_enable_dl_", "enable_dl"},
	{"php_upload_progress_", phpUploadProgressKey},
	{"php_fatal_error_backtraces_", phpFatalErrorBacktracesKey},
}

// phpFixFor returns the ini key and install suffix for a PHP check name.
func phpFixFor(name string) (key, suffix string, ok bool) {
	for _, f := range phpOffFixes {
		if rest, found := strings.CutPrefix(name, f.key); found && rest != "" {
			return f.value, rest, true
		}
	}
	return "", "", false
}

// phpInstallScanDir returns the single scan directory a drop-in can go in.
func phpInstallScanDir(inst phpInstall) (string, bool) {
	if !filepath.IsAbs(inst.scanDir) || strings.Contains(inst.scanDir, string(filepath.ListSeparator)) {
		return "", false
	}
	return filepath.Clean(inst.scanDir), true
}

var debianPHPVersionDir = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)

// phpInstallScanDirs returns every scan directory the drop-in goes in. A
// Debian-style build has one conf.d per SAPI under php/<version>/, and php -i
// reports only the CLI one, so the drop-in goes in each SAPI's conf.d or
// PHP-FPM and mod_php keep the old value while the audit passes.
func phpInstallScanDirs(inst phpInstall) []string {
	dir, ok := phpInstallScanDir(inst)
	if !ok {
		return nil
	}
	if filepath.Base(dir) != "conf.d" {
		return []string{dir}
	}
	verDir := filepath.Dir(filepath.Dir(dir))
	if !debianPHPVersionDir.MatchString(filepath.Base(verDir)) || filepath.Base(filepath.Dir(verDir)) != "php" {
		return []string{dir}
	}
	entries, err := osFS.ReadDir(verDir)
	if err != nil {
		return nil
	}
	var dirs []string
	for _, e := range entries {
		linked := e.Type()&os.ModeSymlink != 0
		if !e.IsDir() && !linked {
			continue
		}
		confd := filepath.Join(verDir, e.Name(), "conf.d")
		info, err := osFS.Lstat(confd)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			continue
		}
		if err != nil || linked || !info.IsDir() {
			return nil
		}
		dirs = append(dirs, confd)
	}
	if !slices.Contains(dirs, dir) {
		return nil
	}
	return dirs
}

func phpDropInPaths(dirs []string) []string {
	paths := make([]string, len(dirs))
	for i, d := range dirs {
		paths[i] = filepath.Join(d, hardeningPHPIniName)
	}
	return paths
}

func findPHPInstall(installs []phpInstall, suffix string) (phpInstall, bool) {
	for _, inst := range installs {
		if inst.shortID == suffix {
			return inst, true
		}
	}
	return phpInstall{}, false
}

// autoFixDescription says what applying check r changes, or "" when the
// check has no automatic fix on this host.
func autoFixDescription(r store.AuditResult, installs []phpInstall) string {
	if d, ok := sshFixDirectives[r.Name]; ok {
		return fmt.Sprintf("Sets '%s %s' at the top of %s, validates it with sshd -t, and reloads sshd.", d.key, d.value, sshdConfigPath)
	}
	if kv, ok := sysctlFixes[r.Name]; ok {
		return fmt.Sprintf("Sets %s = %s now and in %s.", kv.key, kv.value, hardeningSysctlConfPath)
	}
	if kv, ok := cpTweakFixes[r.Name]; ok {
		return fmt.Sprintf("Sets the WHM tweak setting %s to %s.", kv.key, kv.value)
	}
	if dir, ok := hardeningTmpDirs[r.Name]; ok {
		return fmt.Sprintf("Runs chown root:root and chmod 1777 on %s.", dir)
	}
	switch r.Name {
	case "os_shadow_permissions":
		return fmt.Sprintf("Sets %s to mode 0600, or 0640 when a shadow group owns it.", hardeningShadowPath)
	case "cp_compilers":
		return "Restricts compilers to root (" + hardeningCompilersScript + " off, or chmod 0750 " + hardeningCompilerPath + ")."
	case "cp_updates":
		return "Sets UPDATES=daily in " + hardeningCPUpdateConf + "."
	}
	if key, suffix, ok := phpFixFor(r.Name); ok {
		inst, found := findPHPInstall(installs, suffix)
		if !found {
			return ""
		}
		dirs := phpInstallScanDirs(inst)
		if len(dirs) == 0 {
			return ""
		}
		desc := fmt.Sprintf("Writes %s = Off to %s and restarts PHP.", key, strings.Join(phpDropInPaths(dirs), ", "))
		if platform.Detect().WebServer != platform.WSLiteSpeed {
			desc += " Also reloads Apache if running."
		}
		return desc
	}
	return ""
}

// autoFixCautions are the fixes that can disrupt a working host, with what
// each can break. The hardening page leaves them unticked.
var autoFixCautions = map[string]string{
	"os_sysctl_rp_filter":  "Strict reverse-path filtering drops replies on hosts with asymmetric routing or several uplinks.",
	"cp_max_emails_hour":   "Caps every domain at 200 messages an hour, which stops newsletters and other legitimate bulk mail.",
	"cp_nobodyspam":        "Stops mail sent as the nobody user, which breaks PHP mail() where sites send as nobody.",
	"cp_cookie_validation": "Logs cPanel, WHM and webmail users out when their IP address changes, as on mobile networks.",
	"ssh_max_auth_tries":   "Refuses SSH clients that offer more than three keys before the right one.",
}

// annotateAutoFixes fills AutoFix on every failing check CSM can apply, and
// the caution for fixes that can disrupt a working host.
func annotateAutoFixes(results []store.AuditResult, installs []phpInstall) {
	for i := range results {
		if results[i].NotChecked || results[i].Status == "pass" {
			continue
		}
		results[i].AutoFix = autoFixDescription(results[i], installs)
	}
	AnnotateHardeningCautions(results)
}

// AnnotateHardeningCautions attaches current cautions without re-running the
// audit, so saved reports also require an explicit choice after an upgrade.
func AnnotateHardeningCautions(results []store.AuditResult) {
	for i := range results {
		results[i].AutoFixCaution = ""
		if results[i].Status != "pass" && results[i].AutoFix != "" {
			results[i].AutoFixCaution = autoFixCautions[results[i].Name]
		}
	}
}

// ApplyHardening fixes only checks that fail a fresh audit. An empty
// manual selection includes only uncautioned fixes in the category.
func (req HardeningApplyRequest) ApplyHardening(cfg *config.Config) ([]HardeningFixResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	category, names := req.Category, req.Names
	serverType := detectServerType()
	installs := discoverPHPInstalls(serverType)
	report := RunHardeningAudit(cfg)
	var policy hardeningPolicy
	if req.reapply != "" {
		if !req.reapply.matches(cfg.StatePath) {
			out := make([]HardeningFixResult, len(names))
			for i, name := range names {
				out[i] = HardeningFixResult{Name: name, Status: "skipped", Message: errWorkerRulesMismatch.Error(), RulesUnreadable: true}
			}
			return out, nil
		}
		policy = hardeningWorkerPolicy(cfg)
	}

	var targets []store.AuditResult
	var out []HardeningFixResult
	seen := map[string]bool{}
	for _, r := range report.Results {
		if r.Category != category {
			continue
		}
		seen[r.Name] = true
		if len(names) > 0 && !slices.Contains(names, r.Name) {
			continue
		}
		if r.Status == "pass" || r.AutoFix == "" {
			if len(names) > 0 {
				out = append(out, skipped(r, skipReason(r)))
			}
			continue
		}
		if len(names) == 0 && r.AutoFixCaution != "" {
			out = append(out, skipped(r, "Requires explicit selection: "+r.AutoFixCaution))
			continue
		}
		targets = append(targets, r)
	}
	for _, n := range names {
		if !seen[n] {
			out = append(out, HardeningFixResult{Name: n, Title: n, Status: "skipped", Message: "Check is not in this section of the current audit."})
		}
	}

	var ssh, sysctl, php []store.AuditResult
	for _, r := range targets {
		switch {
		case sshFixDirectives[r.Name] != (keyValue{}):
			ssh = append(ssh, r)
		case sysctlFixes[r.Name] != (keyValue{}):
			sysctl = append(sysctl, r)
		case strings.HasPrefix(r.Name, "php_"):
			php = append(php, r)
		default:
			out = append(out, policy.applyHardeningSingle(r))
		}
	}
	ssh = slices.DeleteFunc(ssh, func(r store.AuditResult) bool {
		return policy.stop(r, "", &out)
	})
	if len(ssh) > 0 {
		out = append(out, policy.applySSHFixes(ssh)...)
	}
	if len(sysctl) > 0 {
		out = append(out, policy.applySysctlFixes(sysctl)...)
	}
	if len(php) > 0 {
		out = append(out, policy.applyPHPFixes(php, installs)...)
	}
	return out, nil
}

func skipReason(r store.AuditResult) string {
	if r.NotChecked {
		return "The audit could not check this setting."
	}
	if r.Status == "pass" {
		return "Already passing."
	}
	return "No automatic fix; apply it manually."
}

func applied(r store.AuditResult, msg string) HardeningFixResult {
	return HardeningFixResult{Name: r.Name, Title: r.Title, Status: "applied", Message: msg}
}

func failed(r store.AuditResult, err error) HardeningFixResult {
	return HardeningFixResult{Name: r.Name, Title: r.Title, Status: "failed", Message: err.Error()}
}

func skipped(r store.AuditResult, msg string) HardeningFixResult {
	return HardeningFixResult{Name: r.Name, Title: r.Title, Status: "skipped", Message: msg}
}

// undoPrior is the record an earlier apply of a fix left. It is read before
// this apply changes anything, so every record the apply writes for the fix
// builds on the same one.
type undoPrior struct {
	rec HardeningUndoRecord
	ok  bool
	err error
}

func readUndoPrior(name string) undoPrior {
	rec, ok, err := readHardeningUndo(name)
	return undoPrior{rec, ok, err}
}

// recordHardeningUndo stores what fix r just changed, on top of the record
// an earlier apply left. When it cannot, because reading the previous state
// failed (captureErr), the earlier record is unreadable, or the write fails,
// it returns a note for the result instead: the change stands either way.
func recordHardeningUndo(r store.AuditResult, rec HardeningUndoRecord, prior undoPrior, captureErr error) string {
	err := cmp.Or(captureErr, prior.err)
	if err == nil {
		if prior.ok {
			rec = keepOriginalState(rec, prior.rec)
		}
		rec.Name, rec.Category, rec.AppliedAt = r.Name, r.Category, time.Now().UTC()
		if err = writeHardeningUndo(rec); err == nil {
			if rec.Tweak != nil && rec.Tweak.Previous == "" {
				return " Undo will need WHM Tweak Settings: whmapi1 cannot clear " + rec.Tweak.Key + "."
			}
			return ""
		}
	}
	// Left in place, an older record could undo a setting changed since to
	// its state before an earlier apply.
	if derr := deleteHardeningUndo(r.Name); derr != nil {
		err = fmt.Errorf("%w; removing the older record failed: %v", err, derr)
	}
	return " Undo is unavailable (" + err.Error() + ")."
}

// keepOriginalState folds older, the record of an earlier apply, into rec.
// A setting that still holds what the earlier apply set keeps the state from
// before that apply, so a retry or a second apply never records CSM's own
// change as the state to restore. A setting changed by hand since keeps the
// state found now.
func keepOriginalState(rec, older HardeningUndoRecord) HardeningUndoRecord {
	if older.Kind != rec.Kind {
		return rec
	}
	switch {
	case rec.SSH != nil && older.SSH != nil && strings.EqualFold(rec.SSH.Keyword, older.SSH.Keyword):
		n, o := *rec.SSH, older.SSH
		if n.HadValue && n.PrevValue == o.AppliedValue {
			n.PrevValue, n.HadValue = o.PrevValue, o.HadValue
		}
		rec.SSH = &n
	case rec.Sysctl != nil && older.Sysctl != nil && rec.Sysctl.Key == older.Sysctl.Key:
		n, o := *rec.Sysctl, older.Sysctl
		if n.PrevRuntime == o.AppliedValue {
			n.PrevRuntime = o.PrevRuntime
		}
		stillApplied := !o.RuntimeOnly && len(n.PrevLines) > 0
		for _, line := range n.PrevLines {
			stillApplied = stillApplied && line == o.Key+" = "+o.AppliedValue
		}
		switch {
		case n.RuntimeOnly:
			// This apply did not write the drop-in, so the record keeps the
			// earlier apply's change to it.
			n.PrevLines, n.RuntimeOnly = o.PrevLines, o.RuntimeOnly
		case stillApplied:
			n.PrevLines = o.PrevLines
		}
		rec.Sysctl = &n
	case rec.Tweak != nil && older.Tweak != nil && rec.Tweak.Key == older.Tweak.Key:
		n, o := *rec.Tweak, older.Tweak
		if n.HadValue && n.Previous == o.Applied {
			n.Previous, n.HadValue = o.Previous, o.HadValue
		}
		rec.Tweak = &n
	case rec.PHP != nil:
		same := func(a, b phpUndoState) bool { return a.Path == b.Path && a.Key == b.Key }
		php := make([]phpUndoState, 0, len(rec.PHP)+len(older.PHP))
		for _, n := range rec.PHP {
			i := slices.IndexFunc(older.PHP, func(o phpUndoState) bool { return same(o, n) })
			if i >= 0 && n.HadKey && n.PrevLine == n.Key+" = "+older.PHP[i].Applied {
				n.PrevLine, n.HadKey = older.PHP[i].PrevLine, older.PHP[i].HadKey
			}
			php = append(php, n)
		}
		// Drop-ins this apply did not write keep the earlier change.
		for _, o := range older.PHP {
			if !slices.ContainsFunc(rec.PHP, func(n phpUndoState) bool { return same(o, n) }) {
				php = append(php, o)
			}
		}
		rec.PHP = php
	case rec.Mode != nil && older.Mode != nil:
		n, o := *rec.Mode, older.Mode
		if n.Path == o.Path {
			if n.Mode == o.AppliedMode {
				n.Mode = o.Mode
			}
			if n.UID == o.AppliedUID {
				n.UID = o.UID
			}
			if n.GID == o.AppliedGID {
				n.GID = o.GID
			}
		}
		rec.Mode = &n
	case rec.Compilers != nil && older.Compilers != nil:
		n, o := *rec.Compilers, older.Compilers
		if n.Method == "chmod" && o.Method == "chmod" && n.Path == o.Path {
			if n.Mode == o.AppliedMode {
				n.Mode = o.Mode
			}
			if n.UID == o.AppliedUID {
				n.UID = o.UID
			}
			if n.GID == o.AppliedGID {
				n.GID = o.GID
			}
		}
		rec.Compilers = &n
	case rec.File != nil && older.File != nil:
		n, o := *rec.File, older.File
		if n.Path == o.Path && n.Previous == o.Applied {
			n.Previous = o.Previous
		}
		rec.File = &n
	}
	return rec
}

func hardeningRun(name string, args ...string) ([]byte, error) {
	return hardeningRunWith(cmdExec.RunContext, name, args...)
}

// hardeningRunStdout is hardeningRun for commands whose stdout is parsed.
func hardeningRunStdout(name string, args ...string) ([]byte, error) {
	return hardeningRunWith(cmdExec.RunContextStdout, name, args...)
}

func hardeningRunWith(run func(context.Context, string, ...string) ([]byte, error), name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), hardeningApplyTimeout)
	defer cancel()
	out, err := run(ctx, name, args...)
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("%s timed out", name)
	}
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return out, fmt.Errorf("%s: %w: %s", name, err, firstLines(msg, 3))
		}
		return out, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, " / ")
}

func (policy hardeningPolicy) applyHardeningSingle(r store.AuditResult) HardeningFixResult {
	prior := readUndoPrior(r.Name)
	if kv, ok := cpTweakFixes[r.Name]; ok {
		prev, had, readErr := getWHMTweak(kv.key)
		if refused := policy.refusal(r); refused != nil {
			return *refused
		}
		if err := setWHMTweak(kv.key, kv.value); err != nil {
			return failed(r, err)
		}
		undo := tweakUndoState{Key: kv.key, Previous: prev, HadValue: had, Applied: kv.value}
		note := recordHardeningUndo(r, HardeningUndoRecord{Kind: "tweak", Tweak: &undo}, prior, readErr)
		return applied(r, fmt.Sprintf("Tweak setting %s set to %s.", kv.key, kv.value)+note)
	}
	if refused := policy.refusal(r); refused != nil {
		return *refused
	}
	if dir, ok := hardeningTmpDirs[r.Name]; ok {
		undo, err := fixTmpDir(dir)
		if err != nil {
			return failed(r, err)
		}
		return applied(r, dir+" is now 1777 root:root."+recordHardeningUndo(r, HardeningUndoRecord{Kind: "mode", Mode: &undo}, prior, nil))
	}
	switch r.Name {
	case "os_shadow_permissions":
		undo, err := fixShadow(hardeningShadowPath)
		if err != nil {
			return failed(r, err)
		}
		return applied(r, fmt.Sprintf("%s is now %04o.", hardeningShadowPath, undo.AppliedMode)+
			recordHardeningUndo(r, HardeningUndoRecord{Kind: "mode", Mode: &undo}, prior, nil))
	case "cp_compilers":
		msg, undo, err := restrictCompilers()
		if err != nil {
			return failed(r, err)
		}
		return applied(r, msg+recordHardeningUndo(r, HardeningUndoRecord{Kind: "compilers", Compilers: &undo}, prior, nil))
	case "cp_updates":
		undo, err := setKeyValueFile(hardeningCPUpdateConf, cpUpdatesKey, cpUpdatesValue)
		if err != nil {
			return failed(r, err)
		}
		return applied(r, "UPDATES=daily written to "+hardeningCPUpdateConf+"."+
			recordHardeningUndo(r, HardeningUndoRecord{Kind: "file", File: &undo}, prior, nil))
	}
	return skipped(r, "No automatic fix; apply it manually.")
}

// --- cPanel ---

// getWHMTweak returns a WHM tweak setting's value, and false when the setting
// has none: get_tweaksetting then leaves the value out of its reply.
func getWHMTweak(key string) (string, bool, error) {
	out, err := hardeningRunStdout("whmapi1", "--output=json", "get_tweaksetting", "key="+key)
	if err != nil {
		return "", false, err
	}
	var reply struct {
		Data struct {
			Tweaksetting struct {
				Key   string  `json:"key"`
				Value *string `json:"value"`
			} `json:"tweaksetting"`
		} `json:"data"`
		Metadata struct {
			Result int    `json:"result"`
			Reason string `json:"reason"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(out, &reply); err != nil {
		return "", false, fmt.Errorf("unreadable whmapi1 reply: %w", err)
	}
	if reply.Metadata.Result != 1 {
		return "", false, fmt.Errorf("whmapi1 did not return %s: %s", key, reply.Metadata.Reason)
	}
	// A missing value means unset only in a reply about this key.
	if reply.Data.Tweaksetting.Key != key {
		return "", false, fmt.Errorf("whmapi1 did not return %s", key)
	}
	if reply.Data.Tweaksetting.Value == nil {
		return "", false, nil
	}
	return *reply.Data.Tweaksetting.Value, true, nil
}

// errWHMRefused marks a whmapi1 reply that refused the call, as cPanel's
// validation does for a value the setting does not accept.
var errWHMRefused = errors.New("whmapi1 refused")

func setWHMTweak(key, value string) error {
	out, err := hardeningRunStdout("whmapi1", "--output=json", "set_tweaksetting", "key="+key, "value="+value)
	if err != nil {
		return err
	}
	var reply struct {
		Metadata struct {
			Result int    `json:"result"`
			Reason string `json:"reason"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(out, &reply); err != nil {
		return fmt.Errorf("unreadable whmapi1 reply: %w", err)
	}
	if reply.Metadata.Result != 1 {
		return fmt.Errorf("%w %s=%s: %s", errWHMRefused, key, value, reply.Metadata.Reason)
	}
	return nil
}

func restrictCompilers() (string, compilersUndoState, error) {
	if info, err := os.Stat(hardeningCompilersScript); err == nil && info.Mode().IsRegular() {
		if _, err := hardeningRun(hardeningCompilersScript, "off"); err != nil {
			return "", compilersUndoState{}, err
		}
		return "Compiler access restricted with " + hardeningCompilersScript + " off.", compilersUndoState{Method: "script"}, nil
	}
	target, err := filepath.EvalSymlinks(hardeningCompilerPath)
	if err != nil {
		return "", compilersUndoState{}, err
	}
	st, err := chmodRegular(target, 0o750)
	if err != nil {
		return "", compilersUndoState{}, err
	}
	return target + " is now 0750.", compilersUndoState{Method: "chmod", Path: st.Path, Mode: st.Mode, UID: st.UID, GID: st.GID,
		AppliedMode: st.AppliedMode, AppliedUID: st.AppliedUID, AppliedGID: st.AppliedGID}, nil
}

// setKeyValueFile sets KEY=value in a shell-style config file, replacing
// the first active assignment or appending one. It returns the content
// before and after.
func setKeyValueFile(path, key, value string) (fileUndoState, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return fileUndoState{}, err
	}
	if !info.Mode().IsRegular() {
		return fileUndoState{}, fmt.Errorf("%s is not a regular file", path)
	}
	// #nosec G304 -- fixed operator config path.
	data, err := os.ReadFile(path)
	if err != nil {
		return fileUndoState{}, err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	done := false
	for i, line := range lines {
		if _, ok := keyValueLine(line, key); ok {
			if done {
				lines[i] = "# " + line
				continue
			}
			lines[i] = key + "=" + value
			done = true
		}
	}
	if !done {
		lines = append(lines, key+"="+value)
	}
	updated := strings.Join(lines, "\n") + "\n"
	if err := atomicio.AtomicWrite(path, info.Mode().Perm(), []byte(updated)); err != nil {
		return fileUndoState{}, err
	}
	return fileUndoState{Path: path, Previous: string(data), Applied: updated}, nil
}

// keyValueLine returns the value an active line of a shell-style config
// file sets for key, which matches in any case.
func keyValueLine(line, key string) (string, bool) {
	t := strings.TrimSpace(line)
	k, v, ok := strings.Cut(t, "=")
	if !ok || strings.HasPrefix(t, "#") || !strings.EqualFold(strings.TrimSpace(k), key) {
		return "", false
	}
	return strings.TrimSpace(v), true
}

// --- OS ---

func fixTmpDir(dir string) (modeUndoState, error) {
	return setModeByFD(dir, os.ModeSticky|0o777, true, true)
}

func chmodRegular(path string, mode os.FileMode) (modeUndoState, error) {
	return setModeByFD(path, mode, false, false)
}

// Only the system shadow group needs to read password hashes for unix_chkpwd.
func shadowFixMode(gid uint32, lookup func(string) (*user.Group, error)) (os.FileMode, error) {
	if gid == 0 {
		return 0o600, nil
	}
	group, err := lookup("shadow")
	if err != nil {
		var missing user.UnknownGroupError
		if errors.As(err, &missing) {
			return 0o600, nil
		}
		return 0, fmt.Errorf("look up shadow group: %w", err)
	}
	if group.Gid == strconv.FormatUint(uint64(gid), 10) {
		return 0o640, nil
	}
	return 0o600, nil
}

// fixShadow sets the shadow file's mode through a descriptor opened without
// following a final symlink, keeping the shadow group's read access. It
// returns the state it replaced and the one it set.
func fixShadow(path string) (modeUndoState, error) {
	// #nosec G304 -- fixed system path chosen by the fixer table.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return modeUndoState{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return modeUndoState{}, err
	}
	if !info.Mode().IsRegular() {
		return modeUndoState{}, fmt.Errorf("%s is not a regular file", path)
	}
	undo, err := modeState(path, info)
	if err != nil {
		return modeUndoState{}, err
	}
	mode, err := shadowFixMode(undo.GID, user.LookupGroup)
	if err != nil {
		return modeUndoState{}, err
	}
	if err := f.Chmod(mode); err != nil {
		return modeUndoState{}, err
	}
	undo.AppliedMode, undo.AppliedUID, undo.AppliedGID = stModeBits(mode), undo.UID, undo.GID
	return undo, nil
}

// setModeByFD opens path without following a final symlink and changes the
// mode (and, with chownRoot, the owner) through the descriptor, so the
// object checked is the one changed. It returns the state it replaced and
// the one it set.
func setModeByFD(path string, mode os.FileMode, chownRoot, wantDir bool) (modeUndoState, error) {
	// #nosec G304 -- fixed system paths chosen by the fixer table.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return modeUndoState{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return modeUndoState{}, err
	}
	if wantDir && !info.IsDir() {
		return modeUndoState{}, fmt.Errorf("%s is not a directory", path)
	}
	if !wantDir && !info.Mode().IsRegular() {
		return modeUndoState{}, fmt.Errorf("%s is not a regular file", path)
	}
	undo, err := modeState(path, info)
	if err != nil {
		return modeUndoState{}, err
	}
	undo.AppliedMode, undo.AppliedUID, undo.AppliedGID = stModeBits(mode), undo.UID, undo.GID
	if chownRoot {
		if err := f.Chown(0, 0); err != nil {
			return modeUndoState{}, err
		}
		undo.AppliedUID, undo.AppliedGID = 0, 0
	}
	if err := f.Chmod(mode); err != nil {
		return modeUndoState{}, err
	}
	return undo, nil
}

// modeState is the owner and mode that info, from an fstat, reports for path.
func modeState(path string, info os.FileInfo) (modeUndoState, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return modeUndoState{}, fmt.Errorf("%s: no owner information", path)
	}
	return modeUndoState{Path: path, Mode: stModeBits(info.Mode()), UID: st.Uid, GID: st.Gid}, nil
}

// stModeBits converts mode to the st_mode permission bits records keep.
func stModeBits(mode os.FileMode) uint32 {
	bits := uint32(mode.Perm())
	if mode&os.ModeSetuid != 0 {
		bits |= syscall.S_ISUID
	}
	if mode&os.ModeSetgid != 0 {
		bits |= syscall.S_ISGID
	}
	if mode&os.ModeSticky != 0 {
		bits |= syscall.S_ISVTX
	}
	return bits
}

// applySysctlFixes sets each key at runtime, then persists the ones the
// kernel accepted. A key the kernel rejects is not written, so the next
// boot does not log errors for it.
func (policy hardeningPolicy) applySysctlFixes(items []store.AuditResult) []HardeningFixResult {
	var out []HardeningFixResult
	// Detect a missing drop-in directory before changing the live kernel.
	dir := filepath.Dir(hardeningSysctlConfPath)
	info, err := os.Stat(dir)
	if err == nil && !info.IsDir() {
		err = fmt.Errorf("%s is not a directory", dir)
	}
	if err != nil {
		for _, r := range items {
			out = append(out, failed(r, err))
		}
		return out
	}
	type change struct {
		r       store.AuditResult
		undo    sysctlUndoState
		prior   undoPrior
		readErr error
		note    string
	}
	var changes []change
	for _, r := range items {
		kv := sysctlFixes[r.Name]
		prior := readUndoPrior(r.Name)
		prev, readErr := sysctlRuntime(kv.key)
		if policy.stop(r, "", &out) {
			continue
		}
		if _, err := hardeningRun("sysctl", "-w", kv.key+"="+kv.value); err != nil {
			out = append(out, failed(r, err))
			continue
		}
		undo := sysctlUndoState{Key: kv.key, PrevRuntime: prev, AppliedValue: kv.value, RuntimeOnly: true}
		// A later command can outlive the worker. Keep the completed runtime
		// change undoable even before the batch reaches persistence.
		note := recordHardeningUndo(r, HardeningUndoRecord{Kind: "sysctl", Sysctl: &undo}, prior, readErr)
		changes = append(changes, change{r, undo, prior, readErr, note})
	}
	// A later command can leave an earlier setting waiting for the
	// shared file edit. Its runtime-only undo record is already durable.
	changes = slices.DeleteFunc(changes, func(c change) bool {
		return policy.stop(c.r, "Set at runtime but not persisted."+c.note, &out)
	})
	if len(changes) == 0 {
		return out
	}
	accepted := make([]keyValue, len(changes))
	for i, c := range changes {
		accepted[i] = sysctlFixes[c.r.Name]
	}
	prevLines, persistErr := persistSysctl(accepted)
	for i, c := range changes {
		var res HardeningFixResult
		if persistErr != nil {
			res = failed(c.r, fmt.Errorf("set at runtime but not persisted: %w", persistErr))
		} else {
			c.undo.RuntimeOnly = false
			c.undo.PrevLines = prevLines[i]
			c.note = recordHardeningUndo(c.r, HardeningUndoRecord{Kind: "sysctl", Sysctl: &c.undo}, c.prior, c.readErr)
			res = applied(c.r, fmt.Sprintf("%s = %s set and saved to %s.", accepted[i].key, accepted[i].value, hardeningSysctlConfPath))
		}
		res.Message += c.note
		out = append(out, res)
	}
	return out
}

// sysctlRuntime reads a kernel parameter's current value.
func sysctlRuntime(key string) (string, error) {
	// #nosec G304 -- kernel parameter path built from the fixer table.
	data, err := os.ReadFile(filepath.Join(hardeningProcSys, strings.ReplaceAll(key, ".", "/")))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// persistSysctl writes into the existing system configuration directory. It
// returns, for each key, the drop-in's lines it replaced.
func persistSysctl(kvs []keyValue) ([][]string, error) {
	var lines []string
	// #nosec G304 -- CSM-owned sysctl drop-in.
	if data, err := os.ReadFile(hardeningSysctlConfPath); err == nil {
		lines = strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	} else if errors.Is(err, os.ErrNotExist) {
		lines = []string{sysctlDropInHeader}
	} else {
		return nil, err
	}
	prev := make([][]string, len(kvs))
	for n, kv := range kvs {
		entry := kv.key + " = " + kv.value
		for i, line := range lines {
			if _, ok := sysctlLineValue(line, kv.key); ok {
				prev[n] = append(prev[n], line)
				lines[i] = entry
			}
		}
		if len(prev[n]) == 0 {
			lines = append(lines, entry)
		}
	}
	if err := atomicio.AtomicWrite(hardeningSysctlConfPath, 0o644, []byte(strings.Join(lines, "\n")+"\n")); err != nil {
		return nil, err
	}
	return prev, nil
}

// sysctlLineValue returns the value an active drop-in line sets for key.
func sysctlLineValue(line, key string) (string, bool) {
	t := strings.TrimSpace(line)
	k, v, ok := strings.Cut(t, "=")
	if !ok || strings.HasPrefix(t, "#") || strings.TrimSpace(k) != key {
		return "", false
	}
	return strings.TrimSpace(v), true
}

// A service reload applies several settings at once. It still runs if any
// of those repairs needs it. A stopped reload leaves the writes undoable.
type hardeningReload struct {
	policy  hardeningPolicy
	changes []*HardeningFixResult
}

func (r hardeningReload) stop() bool {
	if r.policy.cfg == nil {
		return false
	}
	unreadable := false
	for _, change := range r.changes {
		refusal := r.policy.refusal(store.AuditResult{Name: change.Name})
		if refusal == nil {
			return false
		}
		if refusal.RulesUnreadable {
			unreadable = true
			break
		}
	}
	for _, change := range r.changes {
		change.Status = "failed"
		change.RulesUnreadable = unreadable
	}
	return true
}

// --- SSH ---

// applySSHFixes writes the directives into one CSM block at the top of
// sshd_config, where sshd's first-value-wins rule makes them effective over
// Includes and later lines. The change is rolled back when sshd -t rejects
// the new file, so a bad edit never reaches the running daemon.
func (policy hardeningPolicy) applySSHFixes(items []store.AuditResult) []HardeningFixResult {
	var directives []keyValue
	var priors []undoPrior
	for _, r := range items {
		directives = append(directives, sshFixDirectives[r.Name])
		priors = append(priors, readUndoPrior(r.Name))
	}
	fail := func(err error) []HardeningFixResult {
		out := make([]HardeningFixResult, 0, len(items))
		for _, r := range items {
			out = append(out, failed(r, err))
		}
		return out
	}

	info, err := os.Lstat(sshdConfigPath)
	if err != nil {
		return fail(err)
	}
	if !info.Mode().IsRegular() {
		return fail(fmt.Errorf("%s is not a regular file", sshdConfigPath))
	}
	// #nosec G304 -- fixed sshd config path.
	orig, err := os.ReadFile(sshdConfigPath)
	if err != nil {
		return fail(err)
	}
	updated, undo, err := rewriteSSHDConfig(string(orig), directives, priors)
	if err != nil {
		return fail(err)
	}
	if err := replaceSSHDConfig(info.Mode().Perm(), orig, []byte(updated)); err != nil {
		return fail(err)
	}

	reload := hardeningReload{policy: policy}
	out := make([]HardeningFixResult, len(items))
	for i, r := range items {
		note := recordHardeningUndo(r, HardeningUndoRecord{Kind: "ssh", SSH: &undo[i]}, priors[i], nil)
		out[i] = applied(r, note)
		reload.changes = append(reload.changes, &out[i])
	}
	msg := "Written to " + sshdConfigPath + " and sshd reloaded."
	if err := reload.sshd(); err != nil {
		msg = "Written to " + sshdConfigPath + ", but reloading sshd failed (" + err.Error() + "); reload it manually."
	}
	for i := range out {
		out[i].Message = msg + out[i].Message
	}
	return out
}

var hardeningConfigWrite = atomicio.AtomicWrite

// replaceSSHDConfig writes updated over orig, keeping orig in .csm-bak, and
// puts orig back when sshd -t rejects the new file.
func replaceSSHDConfig(perm os.FileMode, orig, updated []byte) error {
	backup := sshdConfigPath + ".csm-bak"
	if err := atomicio.AtomicWrite(backup, perm, orig); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	if err := hardeningConfigWrite(sshdConfigPath, perm, updated); err != nil {
		// An error after rename can leave updated in place without validation.
		if rerr := atomicio.AtomicWrite(sshdConfigPath, perm, orig); rerr != nil {
			return errors.Join(err, fmt.Errorf("restoring %s failed: %w; the original is in %s", sshdConfigPath, rerr, backup))
		}
		return err
	}
	if _, err := hardeningRun(sshdBinary(), "-t", "-f", sshdConfigPath); err != nil {
		if rerr := atomicio.AtomicWrite(sshdConfigPath, perm, orig); rerr != nil {
			return fmt.Errorf("sshd -t rejected the change (%v) and restoring %s failed: %v; the original is in %s", err, sshdConfigPath, rerr, backup)
		}
		return fmt.Errorf("sshd -t rejected the change, original restored: %w", err)
	}
	return nil
}

func sshdBinary() string {
	for _, p := range []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "sshd"
}

func (r hardeningReload) sshd() error {
	var errs []error
	for _, unit := range []string{"sshd", "ssh"} {
		if r.stop() {
			return errors.New("automatic reload paused")
		}
		_, err := hardeningRun("systemctl", "reload", unit)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// rewriteSSHDConfig returns content with directives set in the CSM block
// at the top of the file, and what it changed for each directive. Other
// lines in the block stay as they are, and active global lines for the
// settings CSM manages there are commented out so the file reads the way
// sshd applies it.
// It refuses a file whose markers do not enclose one global block.
func rewriteSSHDConfig(content string, directives []keyValue, priors []undoPrior) (string, []sshUndoState, error) {
	byKeyword := map[string]int{}
	for i, d := range directives {
		byKeyword[strings.ToLower(d.key)] = i
	}
	previous := map[string]string{}
	var block, body []string
	damaged := func(problem string) (string, []sshUndoState, error) {
		return "", nil, fmt.Errorf("the CSM block in %s is damaged: %s. Nothing was changed; repair or remove the block, then apply again", sshdConfigPath, problem)
	}
	inBlock, inMatch, seenBlock := false, false, false
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if kw, _, _ := splitSSHDKeyword(t); kw == "match" {
			if inBlock {
				return damaged("it contains a Match line")
			}
			inMatch = true
		}
		switch {
		case t == sshdBlockBegin:
			if seenBlock {
				return damaged("it starts more than once")
			}
			if inMatch {
				return damaged("it starts below a Match line")
			}
			inBlock, seenBlock = true, true
			continue
		case t == sshdBlockEnd:
			if !inBlock {
				return damaged("an end marker has no matching start")
			}
			inBlock = false
			continue
		case inBlock:
			kw, value, ok := splitSSHDKeyword(t)
			// sshd takes the first occurrence of each keyword.
			if _, seen := previous[kw]; ok && !seen {
				previous[kw] = value
			}
			if _, replaced := byKeyword[kw]; !replaced {
				block = append(block, line)
			}
			continue
		}
		body = append(body, line)
	}
	if inBlock {
		return damaged("its last line, " + strconv.Quote(sshdBlockEnd) + ", is missing")
	}
	undo := make([]sshUndoState, len(directives))
	disabled := map[string]int{}
	for i, d := range directives {
		kw := strings.ToLower(d.key)
		prev, had := previous[kw]
		undo[i] = sshUndoState{Keyword: d.key, PrevValue: prev, HadValue: had, AppliedValue: d.value}
		if len(priors) > 0 && priors[i].ok && priors[i].rec.Kind == "ssh" {
			// Lines CSM still holds disabled stay in the record even when the
			// block value was edited or removed by hand.
			older := priors[i].rec.SSH
			if older != nil && strings.EqualFold(older.Keyword, d.key) {
				for _, line := range older.DisabledLines {
					disabled[line]++
				}
			}
		}
	}

	// Keywords an admin added to the block can add up across lines, such as
	// Port and AllowUsers, so only CSM's own replace the global ones.
	managed := map[string]bool{}
	for _, d := range sshFixDirectives {
		kw := strings.ToLower(d.key)
		_, applies := byKeyword[kw]
		_, had := previous[kw]
		managed[kw] = applies || had
	}
	inMatch = false
	for i, line := range body {
		t := strings.TrimSpace(line)
		// Merge in file order and count only comments still present. An
		// uncommented line belongs to this apply, not to both applies.
		if original, ok := strings.CutPrefix(line, sshdDisabledBy); ok && !inMatch && disabled[original] > 0 {
			kw, _, _ := splitSSHDKeyword(strings.TrimSpace(original))
			undo[byKeyword[kw]].DisabledLines = append(undo[byKeyword[kw]].DisabledLines, original)
			disabled[original]--
		}
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		kw, _, _ := splitSSHDKeyword(t)
		if kw == "match" {
			inMatch = true
		}
		if inMatch {
			continue
		}
		if managed[kw] {
			body[i] = sshdDisabledBy + line
			// A keyword already in the block may disable a line too; no
			// directive of this apply owns it.
			if d, ok := byKeyword[kw]; ok {
				undo[d].DisabledLines = append(undo[d].DisabledLines, line)
			}
		}
	}

	settings := make([]string, 0, len(directives))
	for _, d := range directives {
		settings = append(settings, d.key+" "+d.value)
	}
	slices.Sort(settings)
	lines := slices.Concat([]string{sshdBlockBegin}, settings, block, []string{sshdBlockEnd}, body)
	return strings.Join(lines, "\n"), undo, nil
}

// splitSSHDKeyword returns the lowercased keyword of an sshd_config line,
// which may be separated from its value by whitespace or '='.
func splitSSHDKeyword(line string) (string, string, bool) {
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), "", false
	}
	return strings.ToLower(line[:i]), strings.TrimLeft(line[i:], " \t="), true
}

// --- PHP ---

// applyPHPFixes writes the drop-ins, one per scan directory, then restarts
// PHP once. A check is applied only when every directory of its build took
// the drop-in.
func (policy hardeningPolicy) applyPHPFixes(items []store.AuditResult, installs []phpInstall) []HardeningFixResult {
	type change struct {
		item  store.AuditResult
		key   string
		prior undoPrior
		undo  []phpUndoState
		note  string
	}
	type plan struct {
		dirs    []string
		changes []change
	}
	byScanDir := map[string]*plan{}
	var plans []*plan
	var out []HardeningFixResult
	for _, r := range items {
		key, suffix, ok := phpFixFor(r.Name)
		if !ok {
			out = append(out, skipped(r, "No PHP directive for this check."))
			continue
		}
		inst, found := findPHPInstall(installs, suffix)
		p := byScanDir[inst.scanDir]
		if p == nil {
			dirs := phpInstallScanDirs(inst)
			if !found || len(dirs) == 0 {
				out = append(out, skipped(r, "Cannot verify the PHP scan directories. Apply this change manually."))
				continue
			}
			// The audit reads the CLI configuration. Write it last so a failed
			// web SAPI remains visible and the operator can retry the same fix.
			cli := filepath.Clean(inst.scanDir)
			dirs = slices.DeleteFunc(dirs, func(d string) bool { return d == cli })
			p = &plan{dirs: append(dirs, cli)}
			byScanDir[inst.scanDir] = p
			plans = append(plans, p)
		}
		p.changes = append(p.changes, change{item: r, key: key, prior: readUndoPrior(r.Name)})
	}

	var partial []int
	var completed []HardeningFixResult
	for _, p := range plans {
		var err error
		for _, d := range p.dirs {
			// A directory and its undo records can take long enough for a
			// rule to change. Keep the remaining directives independent.
			p.changes = slices.DeleteFunc(p.changes, func(c change) bool {
				var progress string
				if len(c.undo) > 0 {
					progress = "Only some PHP directories were updated." + c.note
				}
				return policy.stop(c.item, progress, &out)
			})
			if len(p.changes) == 0 {
				break
			}
			keys := make([]string, len(p.changes))
			for i, c := range p.changes {
				keys[i] = c.key
			}
			path := filepath.Join(d, hardeningPHPIniName)
			var prev []phpUndoState
			if prev, err = writePHPDropIn(path, keys); err != nil {
				err = fmt.Errorf("updating %s: %w", path, err)
				break
			}
			for i := range p.changes {
				c := &p.changes[i]
				c.undo = append(c.undo, prev[i])
				// The next directory can fail or stall. Save the completed
				// subset now, extending it after each successful write.
				c.note = recordHardeningUndo(c.item, HardeningUndoRecord{Kind: "php", PHP: c.undo}, c.prior, nil)
			}
		}
		for _, c := range p.changes {
			if err != nil {
				res := failed(c.item, err)
				res.Message += c.note
				// Earlier SAPIs still take effect even if a later write failed.
				if len(c.undo) > 0 {
					partial = append(partial, len(out))
				}
				out = append(out, res)
				continue
			}
			completed = append(completed, applied(c.item, fmt.Sprintf("%s = Off written to %s.", c.key, strings.Join(phpDropInPaths(p.dirs), ", "))+c.note))
		}
	}
	if len(partial) > 0 || len(completed) > 0 {
		reload := hardeningReload{policy: policy}
		for _, i := range partial {
			reload.changes = append(reload.changes, &out[i])
		}
		for i := range completed {
			reload.changes = append(reload.changes, &completed[i])
		}
		msg := reload.php()
		for _, change := range reload.changes {
			change.Message += " " + msg
		}
	}
	out = append(out, completed...)
	return out
}

// writePHPDropIn sets keys Off in the drop-in at path. It returns, for each
// key, the drop-in's line for it before; the whole drop-in is rewritten in
// the "key = value" form, so that is the form recorded.
func writePHPDropIn(path string, keys []string) ([]phpUndoState, error) {
	values := map[string]string{}
	var order []string
	f, err := (realOS{}).openRegularFile(path, syscall.O_NOFOLLOW)
	if err == nil {
		defer func() { _ = f.Close() }()
		data, readErr := io.ReadAll(f)
		if readErr != nil {
			return nil, readErr
		}
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := phpIniSetting(line)
			if !ok {
				continue
			}
			if _, dup := values[k]; !dup {
				order = append(order, k)
			}
			values[k] = v
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	undo := make([]phpUndoState, len(keys))
	for i, k := range keys {
		undo[i] = phpUndoState{Path: path, Key: k, Applied: "Off"}
		if v, had := values[k]; had {
			undo[i].PrevLine, undo[i].HadKey = k+" = "+v, true
		}
	}
	for _, k := range keys {
		if _, dup := values[k]; !dup {
			order = append(order, k)
		}
		values[k] = "Off"
	}
	var b strings.Builder
	b.WriteString(phpDropInHeader + "\n")
	for _, k := range order {
		b.WriteString(k + " = " + values[k] + "\n")
	}
	if err := atomicio.AtomicWrite(path, 0o644, []byte(b.String())); err != nil {
		return nil, err
	}
	return undo, nil
}

// phpIniSetting returns the key and value an active ini line sets.
func phpIniSetting(line string) (string, string, bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, ";") {
		return "", "", false
	}
	k, v, ok := strings.Cut(t, "=")
	return strings.TrimSpace(k), strings.TrimSpace(v), ok
}

func restartPHPFPM() (string, error) {
	if info, err := os.Stat(hardeningPHPFPMRestart); err == nil && info.Mode().IsRegular() {
		if _, err := hardeningRun(hardeningPHPFPMRestart); err != nil {
			return "", err
		}
		return "PHP-FPM restarted.", nil
	}
	if _, err := hardeningRun("systemctl", "try-reload-or-restart", "php*-fpm.service"); err != nil {
		return "", err
	}
	return "Running PHP-FPM services restarted.", nil
}

// php makes running PHP load the new drop-ins: PHP-FPM, the PHP Apache
// runs, and LiteSpeed's detached lsphp processes. It reports what it did; a
// failure names what to restart by hand.
func (r hardeningReload) php() string {
	const paused = "Automatic reload paused. Review the PHP settings before restarting services."
	var notes []string
	if r.stop() {
		return paused
	}
	if msg, err := restartPHPFPM(); err != nil {
		notes = append(notes, "Restart PHP-FPM manually ("+err.Error()+").")
	} else {
		notes = append(notes, msg)
	}
	// Not only when Apache is the detected server: nginx may pass its PHP
	// requests to one.
	if platform.Detect().WebServer != platform.WSLiteSpeed {
		if r.stop() {
			return strings.Join(append(notes, paused), " ")
		}
		reloaded, err := hardeningReloadApache()
		if reloaded {
			notes = append(notes, "Apache reloaded.")
		}
		if err != nil {
			notes = append(notes, "PHP run by Apache may keep its old settings: "+strings.Join(strings.Fields(err.Error()), " ")+".")
		}
	}
	if info, err := os.Stat(hardeningLSWSCtrl); err == nil && info.Mode().IsRegular() {
		if r.stop() {
			return strings.Join(append(notes, paused), " ")
		}
		if err := safepath.TouchRegular(hardeningLSPHPRestartMarker, 0o600); err != nil {
			notes = append(notes, "Restart LiteSpeed PHP manually ("+err.Error()+").")
		} else {
			notes = append(notes, "LiteSpeed PHP restart requested.")
		}
	}
	return strings.Join(notes, " ")
}
