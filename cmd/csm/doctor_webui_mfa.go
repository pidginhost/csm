package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/webmfa"
)

// doctorWebUIMFAList asks the daemon for the enrollments, which live in its
// state and not in the config. TestMain pins it.
var doctorWebUIMFAList = func() (json.RawMessage, error) {
	return sendControl(control.CmdWebUIMFAList, nil)
}

// doctorWebUIMFA runs the MFA checks against the daemon's enrollment list.
// A daemon that cannot answer (an older build, a refused command) skips
// them rather than failing doctor.
func doctorWebUIMFA(cfg *config.Config, list func() (json.RawMessage, error)) []DoctorCheck {
	if !cfg.WebUI.Enabled {
		return nil
	}
	raw, err := list()
	if err != nil {
		return nil
	}
	var res control.WebUIMFAListResult
	if json.Unmarshal(raw, &res) != nil {
		return nil
	}
	if res.LoadError != "" {
		return []DoctorCheck{{
			Name:    "webui mfa",
			Status:  "fail",
			Message: "MFA state could not be read (" + res.LoadError + "); admin logins are refused until it is fixed",
			Fix:     "inspect journalctl -u csm.service for the state database error, fix it, then restart csm.service",
		}}
	}
	names := make([]string, 0, len(res.Enrolled))
	var unusable []string
	for _, e := range res.Enrolled {
		names = append(names, e.Name)
		if e.Unusable {
			unusable = append(unusable, e.Name)
		}
	}
	return webUIMFADoctorChecks(cfg, names, unusable...)
}

// webUIMFADoctorChecks checks the enrolled names against the configured
// tokens. unusable lists enrollments whose stored secret is unreadable.
func webUIMFADoctorChecks(cfg *config.Config, enrolled []string, unusable ...string) []DoctorCheck {
	usableByName := make(map[string]bool, len(enrolled))
	for _, name := range enrolled {
		usableByName[name] = true
	}
	for _, name := range unusable {
		usableByName[name] = false
	}
	configured := make(map[string]string, len(cfg.WebUI.Tokens))
	adminEnrolled := false
	var unrestricted []string
	now := time.Now()
	for _, tok := range cfg.WebUI.Tokens {
		configured[tok.Name] = tok.Scope
		if tok.Token == "" || tok.Scope != "admin" || !config.WebUITokenCurrent(tok.IssuedAt, tok.ExpiresAt, now) {
			continue
		}
		if usable, enrolled := usableByName[tok.Name]; enrolled {
			adminEnrolled = adminEnrolled || usable
		} else if len(tok.AllowedIPs) == 0 {
			unrestricted = append(unrestricted, tok.Name)
		}
	}

	var checks []DoctorCheck
	if cfg.WebUI.RequireMFA && !adminEnrolled {
		checks = append(checks, DoctorCheck{
			Name:    "webui mfa",
			Status:  "warn",
			Message: "webui.require_mfa is on but no admin token is enrolled with a usable factor and current credentials, so no one can log in to the Web UI",
			Fix:     "run `csm webui mfa enroll <name>` for an admin token, or set webui.require_mfa: false and restart",
		})
	}
	for _, name := range enrolled {
		scope, ok := configured[name]
		switch {
		case !ok:
			checks = append(checks, DoctorCheck{
				Name:    "webui mfa: " + name,
				Status:  "warn",
				Message: fmt.Sprintf("an MFA enrollment names %q, which is not in webui.tokens; a token added later under that name would use it", name),
				Fix:     "run `csm webui mfa remove " + webmfa.CLIName(name) + "`",
			})
		case scope != "admin":
			checks = append(checks, DoctorCheck{
				Name:    "webui mfa: " + name,
				Status:  "warn",
				Message: fmt.Sprintf("an MFA enrollment names %q, which is not an admin token; it applies again if the token goes back to admin scope", name),
				Fix:     "run `csm webui mfa remove " + webmfa.CLIName(name) + "` unless the token goes back to admin scope",
			})
		}
	}
	for _, name := range unusable {
		checks = append(checks, DoctorCheck{
			Name:    "webui mfa: " + name,
			Status:  "warn",
			Message: fmt.Sprintf("the MFA enrollment for %q is unusable: its stored secret could not be read, so its browser logins always fail", name),
			Fix:     "run `csm webui mfa remove " + webmfa.CLIName(name) + "`, then enroll again with `csm webui mfa enroll " + webmfa.CLIName(name) + "`",
		})
	}
	if cfg.WebUI.RequireMFA {
		for _, name := range unrestricted {
			checks = append(checks, DoctorCheck{
				Name:    "webui mfa: " + name,
				Status:  "warn",
				Message: fmt.Sprintf("admin token %q has no MFA enrollment and no allowed_ips; require_mfa stops its browser logins, but it still works as an API token from any address", name),
				Fix:     "run `csm webui mfa enroll " + webmfa.CLIName(name) + "`, or set allowed_ips on the token",
			})
		}
	}
	if len(checks) == 0 {
		checks = append(checks, DoctorCheck{Name: "webui mfa", Status: "ok"})
	}
	return checks
}
