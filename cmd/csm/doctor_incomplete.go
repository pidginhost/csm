package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// incompleteDoctorCheck names the checks the daemon could not complete for
// several scans in a row. Such a check still reports what it finds, but it
// cannot tell that an earlier finding is gone.
func incompleteDoctorCheck(runs map[string]int) DoctorCheck {
	check := DoctorCheck{Name: "scheduled checks complete", Status: "ok"}
	if len(runs) == 0 {
		return check
	}
	parts := make([]string, 0, len(runs))
	for _, name := range slices.Sorted(maps.Keys(runs)) {
		parts = append(parts, fmt.Sprintf("%s (%d scans)", name, runs[name]))
	}
	check.Status = "warn"
	check.Message = "these checks could not read everything they need, so their earlier findings stay listed: " + strings.Join(parts, ", ")
	check.Fix = "see what each check reads on the detection pages of the documentation, then look for a failing disk or mount, a refused permission or a command that hangs"
	return check
}

const maxDoctorUnreadSites = 5

// quotedPathList quotes the first few paths, since an account may choose
// their names, and counts the rest.
func quotedPathList(paths []string) string {
	var parts []string
	for _, path := range paths[:min(len(paths), maxDoctorUnreadSites)] {
		parts = append(parts, fmt.Sprintf("%+q", path))
	}
	if more := len(paths) - len(parts); more > 0 {
		parts = append(parts, fmt.Sprintf("%d more", more))
	}
	return strings.Join(parts, ", ")
}

// unreadSitesDoctorCheck names the sites, folders and files that several scans
// in a row could not check. An account chooses these names, so they are quoted.
func unreadSitesDoctorCheck(sites map[string][]string) DoctorCheck {
	check := DoctorCheck{Name: "sites readable", Status: "ok"}
	if len(sites) == 0 {
		return check
	}
	paths := slices.Sorted(maps.Keys(sites))
	var parts []string
	for _, path := range paths[:min(len(paths), maxDoctorUnreadSites)] {
		parts = append(parts, fmt.Sprintf("%+q (%s)", path, strings.Join(sites[path], ", ")))
	}
	if more := len(paths) - len(parts); more > 0 {
		parts = append(parts, fmt.Sprintf("%d more", more))
	}
	check.Status = "warn"
	check.Message = "some checks could not read or finish these paths, so earlier findings there can stay listed: " + strings.Join(parts, "; ")
	check.Fix = "look for a document root that is a broken link, a configuration file without a database login, a database that refuses the site's login, a domain name that cannot be decoded, " +
		"a damaged archive, a file the web server gives no answer for or a site with very many files; csm status --json lists every path under unread_sites"
	return check
}
