package alert

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"net/smtp"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

var emailSendTimeout = 10 * time.Second
var smtpDial = func(timeout time.Duration, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).Dial("tcp", addr)
}

func SendEmail(cfg *config.Config, subject, body string) error {
	to := cfg.Alerts.Email.To
	from := cfg.Alerts.Email.From
	smtpAddr := cfg.Alerts.Email.SMTP

	if len(to) == 0 {
		return fmt.Errorf("no email recipients configured")
	}

	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		from,
		strings.Join(to, ", "),
		subject,
		body,
	)

	host := smtpHost(smtpAddr)
	deadline := time.Now().Add(emailSendTimeout)

	// Off the host, a relay that drops or breaks STARTTLS would otherwise get
	// the alert in plaintext; only a loopback relay may fall back.
	if !isLoopbackRelay(host) {
		return sendSMTPWithDeadline(smtpAddr, host, from, to, []byte(msg), deadline, smtpTLSRequired)
	}
	if err := sendSMTPWithDeadline(smtpAddr, host, from, to, []byte(msg), deadline, smtpTLSOpportunistic); err != nil {
		if fallbackErr := sendSMTPWithDeadline(smtpAddr, host, from, to, []byte(msg), deadline, smtpTLSOff); fallbackErr != nil {
			return fmt.Errorf("%w (original: %v)", fallbackErr, err)
		}
	}

	return nil
}

type smtpTLSMode int

const (
	smtpTLSOff smtpTLSMode = iota
	smtpTLSOpportunistic
	smtpTLSRequired
)

// smtpRootCAs is the trust store for relay certificates; nil means the
// system roots.
var smtpRootCAs *x509.CertPool

// isLoopbackRelay reports whether host names this machine's loopback
// interface, where the alert never crosses a network.
func isLoopbackRelay(host string) bool {
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func smtpHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Split(addr, ":")[0]
}

func sendSMTPWithDeadline(addr, host, from string, to []string, msg []byte, deadline time.Time, mode smtpTLSMode) error {
	timeout := time.Until(deadline)
	if timeout <= 0 {
		return fmt.Errorf("smtp send timed out after %s", emailSendTimeout)
	}
	conn, dialErr := smtpDial(timeout, addr)
	if dialErr != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, dialErr)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp deadline: %w", err)
	}
	c, clientErr := smtp.NewClient(conn, host)
	if clientErr != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp connect %s: %w", addr, clientErr)
	}
	defer func() { _ = c.Close() }()

	if err := c.Hello(host); err != nil {
		return fmt.Errorf("smtp hello: %w", err)
	}
	if mode != smtpTLSOff {
		ok, _ := c.Extension("STARTTLS")
		if !ok && mode == smtpTLSRequired {
			return fmt.Errorf("smtp relay %s does not offer STARTTLS, which a non-loopback relay must", addr)
		}
		if ok {
			if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: smtpRootCAs}); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		}
	}
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	for _, addr := range to {
		if err := c.Rcpt(addr); err != nil {
			return fmt.Errorf("smtp rcpt %s: %w", addr, err)
		}
	}
	w, dataErr := c.Data()
	if dataErr != nil {
		return fmt.Errorf("smtp data: %w", dataErr)
	}
	if _, writeErr := w.Write(msg); writeErr != nil {
		return fmt.Errorf("smtp write: %w", writeErr)
	}
	if closeErr := w.Close(); closeErr != nil {
		return fmt.Errorf("smtp close: %w", closeErr)
	}
	if quitErr := c.Quit(); quitErr != nil {
		return fmt.Errorf("smtp quit: %w", quitErr)
	}
	return nil
}
