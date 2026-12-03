package main

import (
	"cmp"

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
	relay := cmp.Or(config.SMTPRelayAddress(cfg.Alerts.Email.SMTP), "the configured relay")
	if err := probe(cfg); err != nil {
		return []DoctorCheck{{
			Name:    "alert email relay",
			Status:  "warn",
			Message: "email alerts cannot be sent through " + relay + ": " + err.Error(),
			Fix:     "check alerts.email.smtp and relay reachability. Remote relays require STARTTLS or implicit TLS on port 465. For a private CA or self-signed relay certificate, set alerts.email.smtp_ca_file.",
		}}
	}
	return []DoctorCheck{{Name: "alert email relay", Status: "ok", Message: relay}}
}
