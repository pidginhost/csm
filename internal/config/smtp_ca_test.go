package config

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// An unusable CA file must not stop a daemon start or reload, which treat
// Validate errors as fatal, but a Settings save of the alerts section
// refuses it.
func TestSMTPCAFileWarnsInValidateAndFailsAtSave(t *testing.T) {
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "missing.pem"), "no certificate": notPEM} {
		t.Run(name, func(t *testing.T) {
			cfg := baseValidationConfig()
			cfg.Alerts.Email.SMTPCAFile = path
			startup := ValidateDaemonStartup(cfg)
			if hasResult(startup, "error", "alerts.email.smtp_ca_file") || !hasResult(startup, "warn", "alerts.email.smtp_ca_file") {
				t.Fatalf("startup validation = %v, want a warning, not an error, for smtp_ca_file", startup)
			}
			// No relay to probe: only the CA file is under test.
			cfg.Alerts.Email.SMTP = ""
			if save := ValidateDeepSection(cfg, "alerts"); !hasResult(save, "error", "alerts.email.smtp_ca_file") {
				t.Fatalf("alerts save validation = %v, want an smtp_ca_file error", save)
			}
		})
	}
}

func TestSMTPCAFileAcceptsPEMCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "relay.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := baseValidationConfig()
	cfg.Alerts.Email.SMTPCAFile = path
	if results := Validate(cfg); !hasResult(results, "ok", "alerts.email.smtp_ca_file") {
		t.Fatalf("Validate = %v, want smtp_ca_file ok", results)
	}
	cfg.Alerts.Email.SMTP = ""
	for _, r := range ValidateDeepSection(cfg, "alerts") {
		if r.Field == "alerts.email.smtp_ca_file" && r.Level != "ok" {
			t.Fatalf("alerts save validation reported %v for a valid CA file", r)
		}
	}
}

func TestSMTPCAFileIgnoredWhileEmailIsOff(t *testing.T) {
	cfg := baseValidationConfig()
	cfg.Alerts.Email.Enabled = false
	cfg.Alerts.Email.SMTPCAFile = filepath.Join(t.TempDir(), "missing.pem")
	for _, r := range append(Validate(cfg), ValidateDeepSection(cfg, "alerts")...) {
		if r.Field == "alerts.email.smtp_ca_file" {
			t.Fatalf("got %v with email alerts off", r)
		}
	}
}

func TestSMTPCAFileBoundsReads(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- AddSMTPCAFile(x509.NewCertPool(), fifo) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted FIFO")
		}
	case <-time.After(time.Second):
		w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = w.Close()
		}
		t.Error("CA validation blocked opening a FIFO")
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "bundle")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, MaxConfigBytes+1); err != nil {
		t.Fatal(err)
	}
	if err := AddSMTPCAFile(x509.NewCertPool(), path); err == nil {
		t.Error("accepted oversized CA file")
	}
}

func TestMalformedRelayWarnsAtStartupAndFailsAtSave(t *testing.T) {
	cfg := baseValidationConfig()
	cfg.Alerts.Email.SMTP = "fixture-marker@smtp.example.test:25"
	startup := ValidateDaemonStartup(cfg)
	if !hasResult(startup, "warn", "alerts.email.smtp") || hasResult(startup, "error", "alerts.email.smtp") {
		t.Error("malformed relay should only warn at startup")
	}
	save := ValidateDeepSection(cfg, "alerts")
	if !hasResult(save, "error", "alerts.email.smtp") {
		t.Error("alerts Settings accepted malformed relay")
	}
	for _, r := range append(startup, save...) {
		if strings.Contains(r.Message, "fixture-marker") {
			t.Error("validation exposed invalid relay input")
		}
	}
}
