package main

import (
	"fmt"
	"slices"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// siteIssueCap bounds the listed problems; the rest are counted.
const siteIssueCap = 20

// Fixes and restores always include /home on a host without a panel.
const manualSiteActionAdvice = "to manually clean or restore files in a site outside /home, add it to account_roots, " + checks.AccountRootsCondition + ", and install the service write grant"

// doctorSiteRoots reports the sites CSM finds in the web server
// configuration. Panel hosts take their sites from the panel.
func doctorSiteRoots(cfg *config.Config) []DoctorCheck {
	if platform.Detect().Panel != platform.PanelNone {
		return nil
	}
	snap := resolveSiteRoots(cfg)
	return append(siteRootsDoctorChecks(snap), siteAccessDoctorChecks(snap.Roots)...)
}

// siteAccessDoctorChecks reports whether the service can write to the sites
// whose web server declaration allows file actions. Sites that account_roots
// authorizes are in the account root row, which may fail. This one never does.
func siteAccessDoctorChecks(roots []checks.SiteRoot) []DoctorCheck {
	var sites []string
	for _, r := range roots {
		declared := slices.ContainsFunc(webServerSources(r), func(s checks.SiteSource) bool { return s.Uses&checks.SiteUseFileAction != 0 })
		configured := slices.ContainsFunc(r.Sources, func(s checks.SiteSource) bool {
			return s.Kind == "account_roots" && s.Uses&checks.SiteUseGrant != 0
		})
		if declared && !configured {
			sites = append(sites, r.Path)
		}
	}
	if len(sites) == 0 {
		return nil
	}
	check := DoctorCheck{Name: "web server sites: write access", Status: "warn"}
	access, err := readAccountServiceAccess()
	if err != nil {
		check.Message = "cannot inspect csm.service write access: " + err.Error()
		check.Fix = "check that systemctl show csm.service works, then run csm doctor again"
		return []DoctorCheck{check}
	}
	var problems []string
	for _, site := range sites {
		if problem := serviceRootProblem(access, "site directory", site); problem != "" {
			problems = append(problems, checks.EscapeSiteText(problem))
		}
	}
	switch {
	case len(problems) > 0:
		check.Message = fmt.Sprintf("the service cannot write to %d of %d sites, so its fixes, quarantine and restore fail there: %s", len(problems), len(sites), cageNameList(problems))
		check.Fix = "run csm systemd-roots --found-sites, review and install the output, then restart csm.service; the command also names each site it leaves out and why"
	case access.MainPID == 0:
		check.Message = fmt.Sprintf("the grants cover all %d sites; start the service to verify its mount access", len(sites))
		check.Fix = "start csm.service and run csm doctor again"
	case access.ProtectSystem != "strict":
		check.Message = "the sites are writable, but csm.service does not use ProtectSystem=strict"
		check.Fix = "restore the packaged service sandbox and use narrow grants"
	default:
		check.Status, check.Message = "ok", fmt.Sprintf("the service can write to all %d sites", len(sites))
	}
	return []DoctorCheck{check}
}

// Every row is a warning at most. The deploy script rolls an upgrade back
// when doctor fails, and ordinary hosts have configuration CSM cannot resolve.
func siteRootsDoctorChecks(snap checks.SiteRoots) []DoctorCheck {
	listed := snap.Problems()
	var hidden []checks.SiteIssue
	if len(listed) > siteIssueCap {
		listed, hidden = listed[:siteIssueCap], listed[siteIssueCap:]
	}
	var rows []DoctorCheck
	for _, i := range listed {
		rows = append(rows, DoctorCheck{Name: "web server site", Status: "warn", Message: i.Message(), Fix: i.Remedy})
	}
	if len(hidden) > 0 {
		gaps := 0
		for _, i := range hidden {
			if i.Severity == checks.SiteIssueGap {
				gaps++
			}
		}
		rows = append(rows, DoctorCheck{Name: "web server site", Status: "warn", Message: fmt.Sprintf("problems not listed: %d, %d of which leave discovery incomplete", len(hidden), gaps),
			Fix: "fix the listed problems, then run csm doctor again to see the rest"})
	}

	summary := DoctorCheck{Name: "web server sites", Status: "ok", Message: fmt.Sprintf("site directories found: %d; discovery complete", len(snap.Roots))}
	switch {
	case !snap.Complete:
		summary.Status = "warn"
		summary.Message = fmt.Sprintf("site directories found: %d; discovery incomplete, so scans and real-time monitoring may miss sites", len(snap.Roots))
		summary.Fix = "fix the problems listed below, then run csm doctor again; to cover a site until then, add its directory to account_roots and restart CSM, " + checks.AccountRootsCondition
		if len(listed) == 0 || listed[0].Severity != checks.SiteIssueGap {
			summary.Message += "; discovery gave no reason"
			summary.Fix = "run csm doctor again, and report the problem if it repeats"
		}
	case len(snap.Roots) == 0:
		summary.Status = "warn"
		summary.Message += "; no running Apache or Nginx declares an existing site directory and account_roots adds none"
		summary.Fix = "if this host serves sites, start its web server, or add each site directory to account_roots, " + checks.AccountRootsCondition + "; otherwise no action is needed"
	}
	if len(snap.Roots) > 0 {
		summary.Message += "; scans cover the sites found, and real-time monitoring covers those present when CSM started"
	}
	return append(append([]DoctorCheck{summary}, rows...), conditionalSitesDoctorChecks(snap.Roots)...)
}

// conditionalSitesDoctorChecks names the sites no unconditional declaration
// covers. Unlike issues, roots carry raw names.
func conditionalSitesDoctorChecks(roots []checks.SiteRoot) []DoctorCheck {
	var sites []string
	outside := false
	for _, r := range roots {
		if len(r.Sources) > 0 && !slices.ContainsFunc(r.Sources, func(s checks.SiteSource) bool { return !s.Conditional }) {
			sites = append(sites, checks.EscapeSiteText(r.Path+" ("+r.Sources[0].Location()+")"))
			outside = outside || !servicePathWithin(r.Path, "/home")
		}
	}
	if len(sites) == 0 {
		return nil
	}
	limit, fix := "", "no action is needed; if the web server should use these sites, check that the condition applies"
	if outside {
		limit, fix = ", but such a declaration does not authorize manual cleanup or restore outside /home", manualSiteActionAdvice
	}
	return []DoctorCheck{{
		Name:   "web server sites: conditional",
		Status: "warn",
		Message: fmt.Sprintf("site directories found only in conditional configuration: %d; CSM cannot confirm that the web server uses them; scans, real-time monitoring and automatic responses are unchanged%s: %s",
			len(sites), limit, cageNameList(sites)),
		Fix: fix,
	}}
}
