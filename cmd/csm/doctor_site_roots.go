package main

import (
	"context"
	"fmt"
	"slices"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// siteIssueCap bounds the listed problems; the rest are counted.
const siteIssueCap = 20

// Fixes and restores always include /home on a host without a panel.
const manualSiteActionAdvice = "to manually clean or restore files in a site outside /home, add it to account_roots and install the service write grant; see the custom account roots guide"

// doctorSiteRoots reports the sites CSM finds in the web server
// configuration. Panel hosts take their sites from the panel.
func doctorSiteRoots(cfg *config.Config) []DoctorCheck {
	if platform.Detect().Panel != platform.PanelNone {
		return nil
	}
	return siteRootsDoctorChecks(checks.ResolveSiteRoots(context.Background(), cfg))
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
		summary.Fix = "fix the problems listed below, then run csm doctor again; a site added to account_roots is scanned, and monitored after a CSM restart, but discovery stays incomplete until they are fixed"
		if len(listed) == 0 || listed[0].Severity != checks.SiteIssueGap {
			summary.Message += "; discovery gave no reason"
			summary.Fix = "run csm doctor again, and report the problem if it repeats"
		}
	case len(snap.Roots) == 0:
		summary.Status = "warn"
		summary.Message += "; no running Apache or Nginx declares an existing site directory and account_roots adds none"
		summary.Fix = "if this host serves sites, start its web server or add the site directories to account_roots; otherwise no action is needed"
	}
	if len(snap.Roots) > 0 {
		summary.Message += "; scans cover the sites found, and real-time monitoring covers those present when CSM started; " + manualSiteActionAdvice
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
