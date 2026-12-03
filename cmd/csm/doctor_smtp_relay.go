package main

import (
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// doctorProbeSMTPRelay is the relay probe doctor runs; tests replace it.
var doctorProbeSMTPRelay = alert.ProbeSMTPRelay

// smtpRelayDoctorCheck connects to the alert email relay under the TLS policy
// the daemon sends with, without sending a message. A failure only warns:
// deploy scripts roll an upgrade back when doctor fails, and a relay that is
// down at that moment must not hold the host on an old release.
func smtpRelayDoctorCheck(cfg *config.Config, probe func(*config.Config) error) []DoctorCheck {
	if !cfg.Alerts.Email.Enabled {
		return nil
	}
	relay := cfg.Alerts.Email.SMTP
	if err := probe(cfg); err != nil {
		return []DoctorCheck{{
			Name:    "alert email relay",
			Status:  "warn",
			Message: "email alerts cannot be sent through " + relay + ": " + err.Error(),
			Fix:     "check that the relay in alerts.email.smtp is reachable; a relay not on this host must offer STARTTLS with a certificate the system trusts, or its CA or self-signed certificate must be in alerts.email.smtp_ca_file, or use the relay's implicit TLS port 465",
		}}
	}
	return []DoctorCheck{{Name: "alert email relay", Status: "ok", Message: relay}}
}
