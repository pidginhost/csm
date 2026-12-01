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

	host, _, err := net.SplitHostPort(smtpAddr)
	if err != nil {
		return fmt.Errorf("smtp relay %s: %w", smtpAddr, err)
	}
	deadline := time.Now().Add(emailSendTimeout)
	message := []byte(msg)
	canRetry, err := sendSMTPWithDeadline(smtpAddr, host, from, to, message, deadline, false)
	if err != nil && canRetry {
		if _, retryErr := sendSMTPWithDeadline(smtpAddr, host, from, to, message, deadline, true); retryErr != nil {
			return fmt.Errorf("%w (original: %v)", retryErr, err)
		}
		return nil
	}
	return err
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

// isLoopbackRelay checks the configured host. The TCP peer is checked after dialing.
func isLoopbackRelay(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback()
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	return lower == "localhost" || strings.HasSuffix(lower, ".localhost")
}

func sendSMTPWithDeadline(addr, host, from string, to []string, msg []byte, deadline time.Time, plaintextRetry bool) (canRetry bool, err error) {
	timeout := time.Until(deadline)
	if timeout <= 0 {
		return false, fmt.Errorf("smtp send timed out after %s", emailSendTimeout)
	}
	localHost := isLoopbackRelay(host)
	conn, err := smtpDial(timeout, addr)
	if err != nil {
		return localHost, fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	// Name resolution can return a different peer on the retry.
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	loopback := localHost && ok && peer.IP.IsLoopback()
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return loopback, fmt.Errorf("smtp deadline: %w", err)
	}

	mode := smtpTLSRequired
	if loopback {
		mode = smtpTLSOpportunistic
		if plaintextRetry {
			mode = smtpTLSOff
		}
	}
	return loopback, sendSMTPMessage(conn, addr, host, from, to, msg, mode)
}

func sendSMTPMessage(conn net.Conn, addr, host, from string, to []string, msg []byte, mode smtpTLSMode) error {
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
