package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/config"
)

// advisoryDoctorCheck reports whether plugins and dependencies are matched
// against current data. It only warns: the deploy script rolls an upgrade
// back on a failure, and a new install has no data for its first minutes.
func advisoryDoctorCheck(cfg *config.Config, now time.Time) DoctorCheck {
	check := DoctorCheck{Name: "vulnerability data", Status: "warn"}
	if !cfg.AdvisoriesEnabled() {
		check.Status = "ok"
		check.Message = "the download is off (advisories.enabled: false); only the list built into CSM and your own advisory file are used"
		return check
	}
	head, err := advisory.Load(cfg.StatePath, func(advisory.Record) {})
	age := now.Sub(head.Generated)
	const logs = "run journalctl -u csm.service -g advisories to see why; the host needs HTTPS access to advisories.url, or set advisories.enabled: false"
	switch {
	case errors.Is(err, os.ErrNotExist):
		check.Message = "vulnerability data has not been downloaded yet, so only a few known plugin problems are found"
		check.Fix = "if csm.service has run for more than 15 minutes, " + logs
		if cfg.Advisories.SigningKey == "" {
			check.Fix = "configure advisories.signing_key for your mirror or set advisories.enabled: false"
		}
	case err != nil:
		check.Message = "vulnerability data cannot be read: " + err.Error()
		check.Fix = "restart csm.service to download it again"
	case age > cfg.AdvisoriesMaxAge():
		check.Message = fmt.Sprintf("vulnerability data is %s old, so newer problems are missed", ageText(age))
		check.Fix = logs
	case head.Counts[advisory.WordPressPlugin] == 0 || head.Counts[advisory.NPM] == 0 || head.Counts[advisory.Composer] == 0:
		check.Message = "vulnerability data holds no WordPress plugin, npm or Composer entries: " + advisoryCounts(head)
		check.Fix = "check the mirror that advisories.url names"
	default:
		check.Status = "ok"
		check.Message = fmt.Sprintf("%s, built %s", advisoryCounts(head), head.Generated.Format(time.RFC3339))
	}
	return check
}

func ageText(age time.Duration) string {
	if days := int(age.Hours() / 24); days >= 2 {
		return fmt.Sprintf("%d days", days)
	}
	return fmt.Sprintf("%d hours", int(age.Hours()))
}

func advisoryCounts(h advisory.Header) string {
	return fmt.Sprintf("%d WordPress plugin, %d npm and %d Composer advisories",
		h.Counts[advisory.WordPressPlugin], h.Counts[advisory.NPM], h.Counts[advisory.Composer])
}
