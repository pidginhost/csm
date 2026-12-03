package alert

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

var emailSendTimeout = 10 * time.Second
var smtpDial = func(timeout time.Duration, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: timeout}).Dial("tcp", addr)
}

// smtpSystemRoots returns the trust store alerts.email.smtp_ca_file adds to.
var smtpSystemRoots = x509.SystemCertPool

var (
	emailFailureHookMu sync.RWMutex
	emailFailureHook   func(relay string, err error)
)

// SetEmailFailureHook installs or clears the receiver of SendEmail failures.
// Every alert email goes through SendEmail, so one receiver sees failures of
// dispatched findings and of the daily summary alike. It must not block.
func SetEmailFailureHook(h func(relay string, err error)) {
	emailFailureHookMu.Lock()
	emailFailureHook = h
	emailFailureHookMu.Unlock()
}

func SendEmail(cfg *config.Config, subject, body string) (err error) {
	defer func() {
		if err == nil {
			return
		}
		emailFailureHookMu.RLock()
		h := emailFailureHook
		emailFailureHookMu.RUnlock()
		if h != nil {
			h(cfg.Alerts.Email.SMTP, err)
		}
	}()
	to := cfg.Alerts.Email.To
	from := cfg.Alerts.Email.From

	if len(to) == 0 {
		return fmt.Errorf("no email recipients configured")
	}

	msg := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		from,
		strings.Join(to, ", "),
		subject,
		body,
	))
	return withRelay(cfg, func(c *smtp.Client) error {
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
		return nil
	})
}

// ProbeSMTPRelay connects to the configured relay under the TLS policy
// SendEmail applies, then quits without sending a message.
func ProbeSMTPRelay(cfg *config.Config) error {
	return withRelay(cfg, func(*smtp.Client) error { return nil })
}

// withRelay runs use on a relay session that has passed the TLS policy.
func withRelay(cfg *config.Config, use func(*smtp.Client) error) error {
	addr := cfg.Alerts.Email.SMTP
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("smtp relay %s: %w", addr, err)
	}
	implicitTLS := port == "465"
	deadline := time.Now().Add(emailSendTimeout)
	canRetry, err := relaySession(cfg, addr, host, implicitTLS, deadline, false, use)
	if err != nil && canRetry {
		if _, retryErr := relaySession(cfg, addr, host, implicitTLS, deadline, true, use); retryErr != nil {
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
	smtpTLSImplicit
)

// isLoopbackRelay checks the configured host. The TCP peer is checked after dialing.
func isLoopbackRelay(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback()
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	return lower == "localhost" || strings.HasSuffix(lower, ".localhost")
}

// relaySession runs one connection under the relay TLS policy. canRetry
// reports a loopback relay that may be tried again in plaintext. Port 465
// speaks TLS from the first byte, so it has no plaintext form to retry.
func relaySession(cfg *config.Config, addr, host string, implicitTLS bool, deadline time.Time, plaintextRetry bool, use func(*smtp.Client) error) (canRetry bool, err error) {
	timeout := time.Until(deadline)
	if timeout <= 0 {
		return false, fmt.Errorf("smtp send timed out after %s", emailSendTimeout)
	}
	plaintextOK := !implicitTLS && isLoopbackRelay(host)
	conn, err := smtpDial(timeout, addr)
	if err != nil {
		return plaintextOK, fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	// Name resolution can return a different peer on the retry.
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	loopback := plaintextOK && ok && peer.IP.IsLoopback()
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return loopback, fmt.Errorf("smtp deadline: %w", err)
	}

	mode := smtpTLSRequired
	switch {
	case implicitTLS:
		mode = smtpTLSImplicit
	case loopback && plaintextRetry:
		mode = smtpTLSOff
	case loopback:
		mode = smtpTLSOpportunistic
	}
	return loopback, smtpSession(conn, cfg, addr, host, mode, use)
}

// relayTLSConfig verifies the relay as the configured host against the
// system roots plus alerts.email.smtp_ca_file. The file is read each time
// TLS starts, so a new certificate or a reload applies to the next alert.
func relayTLSConfig(cfg *config.Config, host string) (*tls.Config, error) {
	roots, err := smtpSystemRoots()
	if err != nil {
		return nil, fmt.Errorf("smtp trust store: %w", err)
	}
	if file := cfg.Alerts.Email.SMTPCAFile; file != "" {
		if err := config.AddSMTPCAFile(roots, file); err != nil {
			return nil, fmt.Errorf("alerts.email.smtp_ca_file: %w", err)
		}
	}
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots}, nil
}

func smtpSession(conn net.Conn, cfg *config.Config, addr, host string, mode smtpTLSMode, use func(*smtp.Client) error) error {
	if mode == smtpTLSImplicit {
		tlsCfg, err := relayTLSConfig(cfg, host)
		if err != nil {
			_ = conn.Close()
			return err
		}
		tc := tls.Client(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return fmt.Errorf("smtp tls %s: %w", addr, err)
		}
		conn = tc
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
	if mode == smtpTLSOpportunistic || mode == smtpTLSRequired {
		ok, _ := c.Extension("STARTTLS")
		if !ok && mode == smtpTLSRequired {
			return fmt.Errorf("smtp relay %s does not offer STARTTLS, which a non-loopback relay must", addr)
		}
		if ok {
			tlsCfg, err := relayTLSConfig(cfg, host)
			if err != nil {
				return err
			}
			if err := c.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		}
	}
	if err := use(c); err != nil {
		return err
	}
	if quitErr := c.Quit(); quitErr != nil {
		return fmt.Errorf("smtp quit: %w", quitErr)
	}
	return nil
}
