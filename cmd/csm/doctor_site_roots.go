package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// siteIssueCap bounds the listed problems of each status, so a long run of
// warnings cannot push out a failure; the rest are counted.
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

func siteRootsDoctorChecks(snap checks.SiteRoots) []DoctorCheck {
	issues := slices.Clone(snap.Issues)
	slices.SortStableFunc(issues, func(a, b checks.SiteIssue) int {
		return cmp.Or(strings.Compare(a.Source.File, b.Source.File), cmp.Compare(a.Source.Line, b.Source.Line))
	})
	var rows []DoctorCheck
	seen := map[string]int{}
	variable := false
	for _, i := range issues {
		status := "fail"
		if i.Severity == checks.SiteIssueWarn || i.VariablePath {
			status = "warn"
		}
		variable = variable || i.VariablePath
		if seen[status]++; seen[status] <= siteIssueCap {
			rows = append(rows, DoctorCheck{Name: "web server site", Status: status, Message: siteIssueMessage(i), Fix: i.Remedy})
		}
	}
	if fails, warns := max(seen["fail"]-siteIssueCap, 0), max(seen["warn"]-siteIssueCap, 0); fails+warns > 0 {
		more := DoctorCheck{Name: "web server site", Status: "warn", Message: fmt.Sprintf("problems not listed: %d fail, %d warn", fails, warns),
			Fix: "fix the listed problems, then run csm doctor again to see the rest"}
		if fails > 0 {
			more.Status = "fail"
		}
		rows = append(rows, more)
	}

	summary := DoctorCheck{Name: "web server sites", Status: "ok", Message: fmt.Sprintf("site directories found: %d; discovery complete", len(snap.Roots))}
	switch {
	case !snap.Complete:
		summary.Status = "fail"
		summary.Message = fmt.Sprintf("site directories found: %d; discovery incomplete, so scans and real-time monitoring may miss sites", len(snap.Roots))
		summary.Fix = "fix the problems listed below, then run csm doctor again; a site added to account_roots is scanned, and monitored after a CSM restart, but discovery stays incomplete until they are fixed"
		switch {
		case seen["fail"] > 0:
		case variable:
			summary.Status = "warn"
		default:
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

// siteIssueMessage renders an issue, whose text is already escaped. It does
// not name the directive: some issues report one that is missing.
func siteIssueMessage(i checks.SiteIssue) string {
	var parts []string
	switch {
	case i.Source.File != "":
		parts = append(parts, siteSourceLocation(i.Source))
	case i.Source.Kind == "account_roots":
		parts = append(parts, i.Source.Kind)
	}
	declared, reason := cmp.Or(i.Source.Path, i.Path), i.Reason
	if declared != "" && declared != i.Source.File {
		parts = append(parts, declared)
	}
	if i.Path != "" && i.Path != declared {
		reason += " at " + i.Path
	}
	return strings.Join(append(parts, reason), ": ")
}

func siteSourceLocation(src checks.SiteSource) string {
	if src.Line == 0 {
		return src.File
	}
	return fmt.Sprintf("%s:%d", src.File, src.Line)
}

// conditionalSitesDoctorChecks names the sites no unconditional declaration
// covers. Unlike issues, roots carry raw names.
func conditionalSitesDoctorChecks(roots []checks.SiteRoot) []DoctorCheck {
	var sites []string
	outside := false
	for _, r := range roots {
		if len(r.Sources) > 0 && !slices.ContainsFunc(r.Sources, func(s checks.SiteSource) bool { return !s.Conditional }) {
			sites = append(sites, checks.EscapeSiteText(r.Path+" ("+siteSourceLocation(r.Sources[0])+")"))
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
