package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
)

// phpShieldExemptDoctorChecks names the accounts the installed Shield does
// not block, and warns when that set is not what php_shield.exempt_accounts
// asks for, including a Shield old enough to let accounts opt out alone.
func phpShieldExemptDoctorChecks(cfg *config.Config) []DoctorCheck {
	shield, err := readBoundedFile(phpShieldPath, 1<<20)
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
	listed := phpshield.ReadExemptList(phpShieldExemptListPath, phpShieldListOwner)
	var problems []string
	if len(unresolved) > 0 {
		problems = append(problems, "no account home for "+strings.Join(unresolved, ", "))
	}
	if !slices.Equal(listed, homes) {
		active := "none"
		if len(listed) > 0 {
			active = strings.Join(listed, ", ")
		}
		problems = append(problems, "currently exempt homes: "+active)
	}
	if len(problems) > 0 {
		return []DoctorCheck{{
			Name: name, Status: "warn",
			Message: strings.Join(problems, ". ") + ". Correct php_shield.exempt_accounts and restart csm.",
			Fix:     "check the account names and restart csm to apply the list",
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
