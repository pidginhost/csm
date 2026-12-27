package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
)

// doctorModSec reads the host's ModSecurity state; a variable for tests.
var doctorModSec = func(cfg *config.Config) []DoctorCheck {
	info := platform.Detect()
	if info.IsCPanel() {
		refs, err := checks.OldRuleNumberExclusions("/etc/apache2/conf.d")
		return append(modSecNumbersDoctorCheck(refs, err), modSecLimitsDoctorCheck(checks.CheckModSecRequestLimits(info))...)
	}
	own, ok := modsec.DefaultPaths(info)
	if !ok {
		return nil
	}
	if cfg.ModSec.RulesFile != "" && cfg.ModSec.RulesFile != own.Rules {
		return []DoctorCheck{{Name: modSecDoctorName, Status: "ok",
			Message: "modsec.rules_file names your own rules file, so CSM installs none of its rules"}}
	}
	// #nosec G304 -- fixed path of the shipped rules.
	rules, err := os.ReadFile(modsecRulesSrcPath)
	if err != nil {
		return []DoctorCheck{{Name: modSecDoctorName, Status: "warn", Message: err.Error(), Fix: "reinstall the csm package"}}
	}
	m, err := webserver.NewModSec(info, rules)
	if err != nil {
		if errors.Is(err, webserver.ErrModSecUnsupported) {
			return nil
		}
		return []DoctorCheck{{Name: modSecDoctorName, Status: "warn", Message: err.Error()}}
	}
	res, _ := m.Status()
	return []DoctorCheck{modSecDoctorCheck(res, cfg.ObserveMode())}
}

const modSecDoctorName = "modsecurity rules"

func modSecDoctorCheck(res webserver.Result, observe bool) DoctorCheck {
	check := DoctorCheck{Name: modSecDoctorName, Status: "warn", Message: res.Message}
	install := "csm webserver-integration modsec install"
	if observe {
		install = "CSM installs no rules in observe mode; set mode: enforce, or run " + install
	}
	switch res.Status {
	case "ok", "skipped":
		check.Status = "ok"
	case "missing", "stale":
		check.Fix = install
	case "log-only", "engine-off":
		check.Fix = "set SecRuleEngine On in your ModSecurity configuration once its log shows no wrong matches, then reload the web server"
	case "manual":
		check.Fix = "move the file out of the web server configuration, then run " + install
	default:
		check.Fix = "correct the web server configuration, then run " + install
	}
	return check
}

// modSecLimitsDoctorCheck tells whether the request limits in CSM's cPanel
// rules can work here.
func modSecLimitsDoctorCheck(limits checks.ModSecRequestLimits, found bool) []DoctorCheck {
	if !found {
		return nil
	}
	check := DoctorCheck{Name: "modsecurity request limits", Status: "ok",
		Message: "login, XML-RPC and REST batch requests are limited per client address"}
	switch {
	case limits.Problem != "":
		check.Status, check.Message, check.Fix = "warn", limits.Problem, limits.Fix
	case len(limits.Disabled) > 0:
		check.Message += fmt.Sprintf(", except where you turned a rule off in CSM: %s", strings.Trim(fmt.Sprint(limits.Disabled), "[]"))
	case !limits.Installed:
		check.Message = "not installed on this web server; CSM detects login and XML-RPC floods from the access log"
	}
	return []DoctorCheck{check}
}

// modSecNumbersDoctorCheck names operator exclusions that still use a number
// CSM moved away from. Such a rule keeps its old number until they change.
func modSecNumbersDoctorCheck(refs []checks.RuleExclusion, err error) []DoctorCheck {
	const name = "modsecurity rule numbers"
	if err != nil {
		return []DoctorCheck{{Name: name, Status: "warn",
			Message: "cannot read every ModSecurity rule exclusion: " + err.Error(),
			Fix:     "run csm doctor as root and make the named file readable"}}
	}
	if len(refs) == 0 {
		return nil
	}
	var found []string
	for i, ref := range refs {
		if i == 5 {
			found = append(found, fmt.Sprintf("%d more", len(refs)-i))
			break
		}
		found = append(found, fmt.Sprintf("%d in %s", ref.Rule, ref.Path))
	}
	return []DoctorCheck{{Name: name, Status: "warn",
		Message: "rule exclusions use old CSM rule numbers: " + strings.Join(found, ", "),
		Fix:     fmt.Sprintf("add the current number (900112 is now %d) beside the old one in each file", modsec.CanonicalRuleID(900112))}}
}
