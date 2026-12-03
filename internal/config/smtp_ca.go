package config

import (
	"crypto/x509"
	"fmt"
	"os"
)

// AddSMTPCAFile adds the certificates in path, the alerts.email.smtp_ca_file
// setting, to pool.
func AddSMTPCAFile(pool *x509.CertPool, path string) error {
	// #nosec G304 -- operator-set path from csm.yaml; the Web UI cannot change it.
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !pool.AppendCertsFromPEM(data) {
		return fmt.Errorf("%s holds no PEM certificate", path)
	}
	return nil
}

// smtpCAFileResults checks alerts.email.smtp_ca_file at level. Validate
// warns, so an unusable file never stops a start or reload; the alerts
// Settings save refuses it.
func smtpCAFileResults(cfg *Config, level string) []ValidationResult {
	file := cfg.Alerts.Email.SMTPCAFile
	if file == "" {
		return nil
	}
	if err := AddSMTPCAFile(x509.NewCertPool(), file); err != nil {
		return []ValidationResult{{level, "alerts.email.smtp_ca_file", err.Error() + "; alert email over TLS fails until it is fixed"}}
	}
	return []ValidationResult{{"ok", "alerts.email.smtp_ca_file", file}}
}
