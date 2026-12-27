package alert

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"syscall"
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

// SetEmailFailureHook installs or clears the receiver of SendEmail failures and
// of messages the relay took for only some of the recipients.
// Every alert email goes through SendEmail, so one receiver sees failures of
// dispatched findings and of the daily summary alike. It must not block.
func SetEmailFailureHook(h func(relay string, err error)) {
	emailFailureHookMu.Lock()
	emailFailureHook = h
	emailFailureHookMu.Unlock()
}

func SendEmail(cfg *config.Config, subject, body string) (err error) {
	addr := config.SMTPRelayAddress(cfg.Alerts.Email.SMTP)
	var refused []error
	defer func() {
		failure := err
		if failure == nil && len(refused) > 0 {
			// The others have the message, so sending it again is wrong. The
			// refused address still has to be reported.
			failure = fmt.Errorf("%d of %d recipients refused, first %w", len(refused), len(cfg.Alerts.Email.To), refused[0])
			fmt.Fprintf(os.Stderr, "Alert email: %v\n", failure)
		}
		if failure == nil {
			return
		}
		emailFailureHookMu.RLock()
		h := emailFailureHook
		emailFailureHookMu.RUnlock()
		if h != nil {
			h(cmp.Or(addr, "the configured relay"), reportableSMTPError(failure))
		}
	}()
	to := cfg.Alerts.Email.To
	from := cfg.Alerts.Email.From

	if len(to) == 0 {
		return fmt.Errorf("no email recipients configured")
	}

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
		from,
		strings.Join(to, ", "),
		subject,
		time.Now().Format(time.RFC1123Z),
		rand.Text(), cmp.Or(cfg.Hostname, "localhost"),
	)
	// Finding text holds attacker-written lines of any length. Relays refuse a
	// message with a line over 998 octets, so the encoding has to wrap them.
	qp := quotedprintable.NewWriter(&msg)
	_, _ = io.WriteString(qp, body)
	_ = qp.Close()
	c, err := openRelay(cfg, addr, func(c *smtp.Client) error {
		if mailErr := c.Mail(from); mailErr != nil {
			return smtpFailure("smtp mail from", mailErr)
		}
		refused = nil // the loopback retry asks again
		for _, recipient := range to {
			rcptErr := c.Rcpt(recipient)
			var reply *textproto.Error
			switch {
			case errors.As(rcptErr, &reply):
				refused = append(refused, smtpFailure(recipient, rcptErr))
			case rcptErr != nil:
				return smtpFailure("smtp rcpt", rcptErr)
			}
			if len(refused) == len(to) {
				return smtpFailure("smtp rcpt", rcptErr)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	// Once DATA starts, a lost reply can mean the relay accepted the
	// message. Never replay it on the loopback plaintext fallback.
	w, err := c.Data()
	if err != nil {
		return smtpFailure("smtp data", err)
	}
	if _, err := w.Write(msg.Bytes()); err != nil {
		return smtpFailure("smtp write", err)
	}
	if err := w.Close(); err != nil {
		return smtpFailure("smtp close", err)
	}
	// The final DATA reply acknowledges delivery. QUIT is a courtesy.
	_ = c.Quit()
	return nil
}

// ProbeSMTPRelay checks the same greeting and TLS policy as a send.
func ProbeSMTPRelay(cfg *config.Config) error {
	c, err := openRelay(cfg, config.SMTPRelayAddress(cfg.Alerts.Email.SMTP), nil)
	if err != nil {
		return reportableSMTPError(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Quit(); err != nil {
		return smtpFailure("smtp quit", err)
	}
	return nil
}

var errSMTPCAFile = errors.New("cannot load alerts.email.smtp_ca_file")

func reportableSMTPError(err error) error {
	if errors.Is(err, errSMTPCAFile) {
		return errSMTPCAFile
	}
	return err
}

// SMTP replies and certificate errors can contain arbitrary peer-supplied
// text. Only local descriptions and numeric reply codes reach alert sinks.
func smtpFailure(stage string, err error) error {
	var reply *textproto.Error
	var cert *tls.CertificateVerificationError
	var netErr net.Error
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &reply):
		return fmt.Errorf("%s: SMTP reply %d", stage, reply.Code)
	case errors.As(err, &cert):
		return fmt.Errorf("%s: certificate verification failed", stage)
	case errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Errorf("%s: timeout", stage)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%s: connection refused", stage)
	case errors.As(err, &dnsErr):
		return fmt.Errorf("%s: name resolution failed", stage)
	default:
		return fmt.Errorf("%s failed", stage)
	}
}

func openRelay(cfg *config.Config, addr string, envelope func(*smtp.Client) error) (*smtp.Client, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New("alerts.email.smtp must contain a relay host and port")
	}
	deadline := time.Now().Add(emailSendTimeout)
	c, canRetry, err := relaySession(cfg, addr, host, port == "465", deadline, false, envelope)
	if err != nil && canRetry {
		c, _, err = relaySession(cfg, addr, host, false, deadline, true, envelope)
	}
	return c, err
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
func relaySession(cfg *config.Config, addr, host string, implicitTLS bool, deadline time.Time, plaintextRetry bool, envelope func(*smtp.Client) error) (*smtp.Client, bool, error) {
	timeout := time.Until(deadline)
	if timeout <= 0 {
		return nil, false, fmt.Errorf("smtp send timed out after %s", emailSendTimeout)
	}
	plaintextOK := !implicitTLS && isLoopbackRelay(host)
	conn, err := smtpDial(timeout, addr)
	if err != nil {
		return nil, plaintextOK, smtpFailure("smtp dial "+addr, err)
	}
	// Name resolution can return a different peer on the retry.
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	loopback := plaintextOK && ok && peer.IP.IsLoopback()
	if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
		_ = conn.Close()
		return nil, loopback, smtpFailure("smtp deadline", deadlineErr)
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
	// Bound the entire incoming transcript, including the TLS handshake.
	// Each configured recipient can require a separate reply and TLS record.
	input := io.LimitReader(conn, (1<<20)+1024*int64(len(cfg.Alerts.Email.To)))
	c, err := smtpSession(smtpInputConn{Conn: conn, input: input}, cfg, addr, host, mode)
	if err == nil && envelope != nil {
		err = envelope(c)
	}
	if err != nil {
		_ = conn.Close()
		return nil, loopback, err
	}
	return c, false, nil
}

type smtpInputConn struct {
	net.Conn
	input io.Reader
}

func (c smtpInputConn) Read(p []byte) (int, error) { return c.input.Read(p) }

// relayTLSConfig verifies the relay as the configured host against the
// system roots plus alerts.email.smtp_ca_file. The file is read each time
// TLS starts, so a new certificate or a reload applies to the next alert.
func relayTLSConfig(cfg *config.Config, host string) (*tls.Config, error) {
	roots, err := smtpSystemRoots()
	file := cfg.Alerts.Email.SMTPCAFile
	if err != nil {
		if file == "" {
			return nil, errors.New("cannot load system certificate roots")
		}
		roots = x509.NewCertPool()
	}
	if file != "" {
		if err := config.AddSMTPCAFile(roots, file); err != nil {
			return nil, fmt.Errorf("%w: %w", errSMTPCAFile, err)
		}
	}
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots}, nil
}

func smtpSession(conn net.Conn, cfg *config.Config, addr, host string, mode smtpTLSMode) (*smtp.Client, error) {
	if mode == smtpTLSImplicit {
		tlsCfg, err := relayTLSConfig(cfg, host)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return nil, smtpFailure("smtp tls "+addr, err)
		}
		conn = tc
	}
	c, clientErr := smtp.NewClient(conn, host)
	if clientErr != nil {
		return nil, smtpFailure("smtp connect "+addr, clientErr)
	}

	if err := c.Hello(cmp.Or(cfg.Hostname, "localhost")); err != nil {
		return nil, smtpFailure("smtp hello", err)
	}
	if mode == smtpTLSOpportunistic || mode == smtpTLSRequired {
		ok, _ := c.Extension("STARTTLS")
		if !ok && mode == smtpTLSRequired {
			return nil, fmt.Errorf("smtp relay %s does not offer STARTTLS, which a non-loopback relay must", addr)
		}
		if ok {
			tlsCfg, err := relayTLSConfig(cfg, host)
			if err != nil {
				return nil, err
			}
			if err := c.StartTLS(tlsCfg); err != nil {
				return nil, smtpFailure("smtp starttls", err)
			}
		}
	}
	return c, nil
}
