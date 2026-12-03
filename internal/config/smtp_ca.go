package config

import (
	"crypto/x509"
	"fmt"
	"os"
	"syscall"
)

// AddSMTPCAFile adds the certificates in path, the alerts.email.smtp_ca_file
// setting, to pool.
func AddSMTPCAFile(pool *x509.CertPool, path string) error {
	// #nosec G304 -- operator-set path from csm.yaml; the Web UI cannot change it.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	data, err := readConfigBytesLimited(f)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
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
		message := "cannot load PEM certificates from the configured CA file"
		if level == "error" {
			message = err.Error()
		}
		return []ValidationResult{{level, "alerts.email.smtp_ca_file", message}}
	}
	return []ValidationResult{{"ok", "alerts.email.smtp_ca_file", file}}
}
