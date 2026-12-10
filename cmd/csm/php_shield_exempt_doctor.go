package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
)

var phpShieldDoctorScriptPath = phpShieldPath

// phpShieldExemptDoctorChecks names the accounts the installed Shield does
// not block, and warns when that set is not what php_shield.exempt_accounts
// asks for, including a Shield old enough to let accounts opt out alone.
func phpShieldExemptDoctorChecks(cfg *config.Config) []DoctorCheck {
	// #nosec G304 -- fixed Shield path, overridden only in tests.
	shield, err := os.ReadFile(phpShieldDoctorScriptPath)
	if err != nil {
		return nil
	}
	const name = "php shield: exempt accounts"
	if !strings.Contains(string(shield), "'"+phpshield.ExemptListPath+"'") {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "the installed PHP Shield is older than this CSM: any account can switch it off with a file in its home",
			Fix:     "run `csm install --php-shield-only`; it moves those accounts into php_shield.exempt_accounts",
		}}
	}
	homes, unresolved := phpshield.ExemptHomes(cfg.PHPShield.ExemptAccounts, resolvePHPShieldExemptHome)
	if len(unresolved) > 0 {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: fmt.Sprintf("php_shield.exempt_accounts names %s, which has no account home; the Shield keeps blocking it", strings.Join(unresolved, ", ")),
			Fix:     "remove the entry from php_shield.exempt_accounts, or correct the account name",
		}}
	}
	if !slices.Equal(phpshield.ReadExemptList(phpShieldExemptListPath), homes) {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "the Shield's exempt list differs from php_shield.exempt_accounts until csm restarts",
			Fix:     "restart csm to apply php_shield.exempt_accounts",
		}}
	}
	if len(cfg.PHPShield.ExemptAccounts) == 0 {
		return []DoctorCheck{{Name: name, Status: "ok", Message: "no account is exempt from blocking"}}
	}
	return []DoctorCheck{{
		Name:    name,
		Status:  "ok",
		Message: fmt.Sprintf("blocking is off for %s; what it would block is still reported", strings.Join(cfg.PHPShield.ExemptAccounts, ", ")),
	}}
}
