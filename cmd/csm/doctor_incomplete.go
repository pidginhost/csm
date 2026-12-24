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
