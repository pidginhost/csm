// Package kernelcare interprets the CVE identifiers in KernelCare patch reports.
package kernelcare

import (
	"regexp"
	"strings"
)

var cveID = regexp.MustCompile(`\bCVE-[0-9]{4}-[0-9]{4,}\b`)

// Covers reports whether patch information names every requested CVE.
func Covers(patchInfo string, cves ...string) bool {
	if len(cves) == 0 || patchInfo == "" {
		return false
	}
	missing := make(map[string]bool, len(cves))
	for _, cve := range cves {
		missing[cve] = true
	}
	for line := range strings.SplitSeq(patchInfo, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		if key != "kpatch-cve" && key != "kpatch-cve-url" {
			continue
		}
		for _, id := range cveID.FindAllString(value, -1) {
			delete(missing, id)
		}
		if len(missing) == 0 {
			return true
		}
	}
	return false
}
