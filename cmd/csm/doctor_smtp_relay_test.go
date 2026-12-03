package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

func TestSMTPRelayDoctorCheckWarnsWithTheFix(t *testing.T) {
	cfg := validDoctorConfig()
	cfg.Alerts.Email.SMTP = "smtp.example.test:25"
	checks := smtpRelayDoctorCheck(cfg, func(got *config.Config) error {
		if got != cfg {
			t.Error("probe did not get the loaded config")
		}
		return errors.New("smtp relay smtp.example.test:25 does not offer STARTTLS, which a non-loopback relay must")
	})
	if len(checks) != 1 {
		t.Fatalf("checks = %+v, want one", checks)
	}
	c := checks[0]
	// A relay outage must not fail doctor, which deploy scripts gate upgrades on.
	if c.Name != "alert email relay" || c.Status != "warn" || !strings.Contains(c.Message, "smtp.example.test:25") || !strings.Contains(c.Message, "does not offer STARTTLS") {
		t.Fatalf("check = %+v, want a warning naming the relay and the failure", c)
	}
	for _, want := range []string{"STARTTLS", "alerts.email.smtp_ca_file", "465"} {
		if !strings.Contains(c.Fix, want) {
			t.Errorf("fix %q does not mention %q", c.Fix, want)
		}
	}
}

func TestSMTPRelayDoctorCheckPasses(t *testing.T) {
	checks := smtpRelayDoctorCheck(validDoctorConfig(), func(*config.Config) error { return nil })
	if len(checks) != 1 || checks[0].Name != "alert email relay" || checks[0].Status != "ok" || !strings.Contains(checks[0].Message, "localhost:25") {
		t.Fatalf("checks = %+v, want one ok line naming the relay", checks)
	}
}

func TestSMTPRelayDoctorCheckSkipsDisabledEmail(t *testing.T) {
	cfg := validDoctorConfig()
	cfg.Alerts.Email.Enabled = false
	checks := smtpRelayDoctorCheck(cfg, func(*config.Config) error {
		t.Fatal("probed the relay with email alerts off")
		return nil
	})
	if checks != nil {
		t.Fatalf("checks = %+v, want none", checks)
	}
}

func TestBuildDoctorReportProbesTheAlertRelay(t *testing.T) {
	previous := doctorProbeSMTPRelay
	t.Cleanup(func() { doctorProbeSMTPRelay = previous })
	doctorProbeSMTPRelay = func(*config.Config) error {
		return errors.New("smtp dial localhost:25: connection refused")
	}
	report := buildDoctorReport(
		func() (*config.Config, error) { return validDoctorConfig(), nil },
		func() ([]byte, error) { return nil, errors.New("daemon not running") },
		integrityOK,
	)
	var relay *DoctorCheck
	for i := range report.Checks {
		if report.Checks[i].Name == "alert email relay" {
			relay = &report.Checks[i]
		}
	}
	// The probe needs no daemon, so it reports while the daemon is down.
	if relay == nil || relay.Status != "warn" || !strings.Contains(relay.Message, "connection refused") {
		t.Fatalf("checks = %+v, want an alert email relay warning", report.Checks)
	}
	out, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"name":"alert email relay","status":"warn"`) {
		t.Fatalf("JSON report lacks the relay check: %s", out)
	}
}

func TestDoctorHidesMalformedSMTPRelay(t *testing.T) {
	cfg := validDoctorConfig()
	for _, addr := range []string{"smtp://fixture-marker@smtp.example.test:25", "fixture-marker@smtp.example.test:25"} {
		cfg.Alerts.Email.SMTP = addr
		cfg.Firewall = &firewall.FirewallConfig{Enabled: true, TCPOut: []int{443}}
		checks, _ := doctorConfigValidation(cfg)
		for _, c := range checks {
			if strings.Contains(c.Message, "fixture-marker") {
				t.Error("config diagnostics exposed malformed relay credentials")
			}
		}
		checks = smtpRelayDoctorCheck(cfg, alert.ProbeSMTPRelay)
		if len(checks) != 1 || checks[0].Status != "warn" || strings.Contains(checks[0].Message, "fixture-marker") {
			t.Error("doctor must warn without printing malformed relay credentials")
		}
	}
}

func TestDoctorHidesInvalidCAValue(t *testing.T) {
	cfg := validDoctorConfig()
	cfg.Alerts.Email.SMTPCAFile = "fixture-marker: misplaced value"
	checks, invalid := doctorConfigValidation(cfg)
	if invalid {
		t.Fatal("unreadable CA failed config validation")
	}
	for _, c := range checks {
		if c.Name == "config: alerts.email.smtp_ca_file" {
			if c.Status != "warn" || strings.Contains(c.Message, "fixture-marker") {
				t.Error("expected a safe CA warning")
			}
			return
		}
	}
	t.Fatal("missing CA warning")
}
