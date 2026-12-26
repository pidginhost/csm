package alert

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

type smtpPeerConn struct {
	net.Conn
	peer *net.TCPAddr
}

func (c smtpPeerConn) RemoteAddr() net.Addr { return c.peer }

// tlsRelay is an SMTP relay on a local socket that records whether the
// message body arrived and whether it arrived inside TLS.
type tlsRelay struct {
	greeting      string
	wantHelloName string
	dataReply     string
	quitReply     string
	rejectRcpt    map[string]string // recipient address to refusal reply
	offerStartTLS bool
	implicitTLS   bool             // TLS from the first byte, as on port 465
	cert          *tls.Certificate // nil: the TLS handshake fails

	mu          sync.Mutex
	connections int
	gotData     bool
	dataOverTLS bool
	message     string // last DATA payload, still dot-stuffed
	handshakes  int
	sawStartTLS bool
}

func (r *tlsRelay) install(t *testing.T, peers ...net.IP) {
	t.Helper()
	// A real socket, not net.Pipe: a client that rejects the certificate
	// stops reading mid-handshake, and an unbuffered pipe would deadlock.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.connections++
			r.mu.Unlock()
			go r.serve(conn)
		}
	}()
	previous := smtpDial
	smtpDial = func(timeout time.Duration, _ string) (net.Conn, error) {
		conn, err := net.DialTimeout("tcp", ln.Addr().String(), timeout)
		if err != nil || len(peers) == 0 {
			return conn, err
		}
		ip := peers[0]
		peers = peers[1:]
		return smtpPeerConn{conn, &net.TCPAddr{IP: ip, Port: 25}}, nil
	}
	t.Cleanup(func() {
		smtpDial = previous
		_ = ln.Close()
	})
}

func (r *tlsRelay) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	c := conn
	inTLS := false
	rd := bufio.NewReader(c)
	write := func(s string) { _, _ = c.Write([]byte(s)) }
	handshake := func() bool {
		if r.cert == nil {
			return false
		}
		tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*r.cert}, MinVersion: tls.VersionTLS12})
		if tc.Handshake() != nil {
			return false
		}
		r.mu.Lock()
		r.handshakes++
		r.mu.Unlock()
		c, inTLS, rd = tc, true, bufio.NewReader(tc)
		return true
	}
	if r.implicitTLS && !handshake() {
		return
	}
	if r.greeting != "" {
		write(r.greeting + "\r\n")
		if !strings.HasPrefix(r.greeting, "220 ") {
			return
		}
	} else {
		write("220 relay\r\n")
	}
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToLower(strings.TrimSpace(line))
		switch {
		case r.wantHelloName != "" && (strings.HasPrefix(cmd, "ehlo ") || strings.HasPrefix(cmd, "helo ")) && strings.Fields(cmd)[1] != r.wantHelloName:
			write("550 invalid greeting name\r\n")
		case strings.HasPrefix(cmd, "ehlo"):
			if r.offerStartTLS && !inTLS {
				write("250-relay\r\n250 STARTTLS\r\n")
			} else {
				write("250 relay\r\n")
			}
		case cmd == "starttls":
			r.mu.Lock()
			r.sawStartTLS = true
			r.mu.Unlock()
			write("220 go ahead\r\n")
			if !handshake() {
				return
			}
		case strings.HasPrefix(cmd, "data"):
			write("354 go\r\n")
			var message strings.Builder
			longest := 0
			for {
				l, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				message.WriteString(l)
				longest = max(longest, len(strings.TrimRight(l, "\r\n")))
			}
			// Stock relays refuse lines past the RFC 5322 limit.
			if longest > 998 {
				write("550 maximum allowed line length is 998 octets\r\n")
				continue
			}
			r.mu.Lock()
			r.gotData, r.dataOverTLS, r.message = true, inTLS, message.String()
			r.mu.Unlock()
			if r.dataReply != "" {
				write(r.dataReply + "\r\n")
				return
			}
			write("250 queued\r\n")
		case cmd == "quit":
			if r.quitReply != "" {
				write(r.quitReply + "\r\n")
				return
			}
			write("221 bye\r\n")
			// Like a real relay, let the client close first so its TLS
			// close_notify has somewhere to go.
			_, _ = io.Copy(io.Discard, c)
			return
		case strings.HasPrefix(cmd, "rcpt to:<") && r.rejectRcpt[strings.TrimSuffix(strings.TrimPrefix(cmd, "rcpt to:<"), ">")] != "":
			write(r.rejectRcpt[strings.TrimSuffix(strings.TrimPrefix(cmd, "rcpt to:<"), ">")] + "\r\n")
		default:
			write("250 ok\r\n")
		}
	}
}

func (r *tlsRelay) received() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.message
}

func (r *tlsRelay) result() (connections int, gotData, overTLS bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connections, r.gotData, r.dataOverTLS
}

func (r *tlsRelay) tlsResult() (handshakes int, sawStartTLS bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.handshakes, r.sawStartTLS
}

// relayCert returns a certificate for host and a pool that trusts it.
func relayCert(t *testing.T, host string) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.DNSNames = nil
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// trustRelay stands pool in for the system roots.
func trustRelay(t *testing.T, pool *x509.CertPool) {
	t.Helper()
	previous := smtpSystemRoots
	smtpSystemRoots = func() (*x509.CertPool, error) { return pool.Clone(), nil }
	t.Cleanup(func() { smtpSystemRoots = previous })
}

// writeCAFile writes cert as a PEM file for alerts.email.smtp_ca_file.
func writeCAFile(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "relay-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func relayConfig(addr string) *config.Config {
	cfg := &config.Config{}
	cfg.Alerts.Email.To = []string{"admin@example.com"}
	cfg.Alerts.Email.From = "csm@example.com"
	cfg.Alerts.Email.SMTP = addr
	return cfg
}

func TestSendEmailRemoteRelayRequiresStartTLS(t *testing.T) {
	relay := &tlsRelay{}
	relay.install(t)

	err := SendEmail(relayConfig("smtp.example.test:25"), "sub", "secret body")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("err = %v, want a STARTTLS requirement error", err)
	}
	if _, gotData, _ := relay.result(); gotData {
		t.Fatal("alert was sent in plaintext to a relay without STARTTLS")
	}
}

func TestSendEmailRemoteRelayDoesNotFallBackAfterTLSFailure(t *testing.T) {
	relay := &tlsRelay{offerStartTLS: true} // handshake fails
	relay.install(t)

	err := SendEmail(relayConfig("smtp.example.test:25"), "sub", "secret body")
	if err == nil || !strings.Contains(err.Error(), "starttls") {
		t.Fatalf("err = %v, want the starttls failure", err)
	}
	connections, gotData, _ := relay.result()
	if gotData {
		t.Fatal("alert was resent in plaintext after STARTTLS failed")
	}
	if connections != 1 {
		t.Fatalf("connections = %d, want 1 (no plaintext retry)", connections)
	}
}

func TestSendEmailRemoteRelayRejectsUntrustedCertificate(t *testing.T) {
	cert, _ := relayCert(t, "smtp.example.test")
	relay := &tlsRelay{offerStartTLS: true, cert: cert}
	relay.install(t)

	err := SendEmail(relayConfig("smtp.example.test:25"), "sub", "secret body")
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v, want a certificate verification error", err)
	}
	if _, gotData, _ := relay.result(); gotData {
		t.Fatal("alert reached a relay with an untrusted certificate")
	}
}

func TestSendEmailDeliversOverTLS(t *testing.T) {
	for _, host := range []string{"smtp.example.test", "mail.localhost"} {
		t.Run(host, func(t *testing.T) {
			cert, pool := relayCert(t, host)
			trustRelay(t, pool)
			relay := &tlsRelay{offerStartTLS: true, cert: cert}
			relay.install(t)

			if err := SendEmail(relayConfig(net.JoinHostPort(host, "25")), "sub", "body"); err != nil {
				t.Fatalf("SendEmail: %v", err)
			}
			if connections, gotData, overTLS := relay.result(); connections != 1 || !gotData || !overTLS {
				t.Fatalf("connections=%d gotData=%v overTLS=%v, want one TLS delivery", connections, gotData, overTLS)
			}
		})
	}
}

func TestSendEmailRequiresTLSOnNonLoopbackPeer(t *testing.T) {
	remote := net.ParseIP("192.0.2.25")
	for _, tc := range []struct {
		name  string
		peers []net.IP
	}{
		{"initial connection", []net.IP{remote}},
		{"fallback connection", []net.IP{net.IPv4(127, 0, 0, 1), remote}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := &tlsRelay{offerStartTLS: len(tc.peers) == 2}
			relay.install(t, tc.peers...)
			err := SendEmail(relayConfig("mail.localhost:25"), "sub", "body")
			connections, gotData, _ := relay.result()
			if err == nil || gotData || connections != len(tc.peers) {
				t.Fatalf("err=%v connections=%d gotData=%v, want refusal after %d connections", err, connections, gotData, len(tc.peers))
			}
		})
	}
}

func TestSendEmailLoopbackRetriesFailedDial(t *testing.T) {
	relay := &tlsRelay{}
	relay.install(t)
	dial := smtpDial
	attempts := 0
	smtpDial = func(timeout time.Duration, addr string) (net.Conn, error) {
		attempts++
		if attempts == 1 {
			return nil, io.EOF
		}
		return dial(timeout, addr)
	}
	if err := SendEmail(relayConfig("localhost:25"), "sub", "body"); err != nil {
		t.Fatal(err)
	}
	if _, gotData, _ := relay.result(); !gotData || attempts != 2 {
		t.Fatalf("gotData=%v attempts=%d, want delivery on the second dial", gotData, attempts)
	}
}

func TestSendEmailScopedRelayVerifiesIPCertificate(t *testing.T) {
	cert, pool := relayCert(t, "2001:db8::1")
	trustRelay(t, pool)
	relay := &tlsRelay{offerStartTLS: true, cert: cert}
	relay.install(t)

	if err := SendEmail(relayConfig("[2001:db8::1%eth0]:25"), "sub", "body"); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}
	if _, gotData, overTLS := relay.result(); !gotData || !overTLS {
		t.Fatalf("gotData=%v overTLS=%v, want delivery inside TLS", gotData, overTLS)
	}
}

func TestSendEmailRemoteRelayRejectsWrongCertificateName(t *testing.T) {
	cert, pool := relayCert(t, "other.example.test")
	trustRelay(t, pool)
	relay := &tlsRelay{offerStartTLS: true, cert: cert}
	relay.install(t)

	err := SendEmail(relayConfig("smtp.example.test:25"), "sub", "body")
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v, want a certificate name error", err)
	}
	if connections, gotData, _ := relay.result(); connections != 1 || gotData {
		t.Fatalf("connections=%d gotData=%v, want one rejected delivery", connections, gotData)
	}
}

func TestSendEmailLoopbackRelayKeepsPlaintextFallback(t *testing.T) {
	for _, addr := range []string{"localhost:25", "127.0.0.1:25", "[::1]:25", "mail.localhost:25"} {
		t.Run(addr, func(t *testing.T) {
			relay := &tlsRelay{offerStartTLS: true} // handshake fails
			relay.install(t)

			if err := SendEmail(relayConfig(addr), "sub", "body"); err != nil {
				t.Fatalf("SendEmail: %v", err)
			}
			connections, gotData, overTLS := relay.result()
			if !gotData || overTLS || connections != 2 {
				t.Fatalf("connections=%d gotData=%v overTLS=%v, want plaintext retry on loopback", connections, gotData, overTLS)
			}
		})
	}
}

func TestSendEmailLoopbackRelayWithoutStartTLS(t *testing.T) {
	relay := &tlsRelay{}
	relay.install(t)

	if err := SendEmail(relayConfig("localhost:25"), "sub", "body"); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}
	if _, gotData, _ := relay.result(); !gotData {
		t.Fatal("loopback relay without STARTTLS did not get the alert")
	}
}

func TestIsLoopbackRelay(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost":                  true,
		"LOCALHOST":                  true,
		"mail.localhost":             true,
		"127.0.0.1":                  true,
		"127.0.0.53":                 true,
		"::1":                        true,
		"192.0.2.10":                 false,
		"2001:db8::1":                false,
		"2001:db8::1%mail.localhost": false,
		"localhost.example":          false,
		"notlocalhost":               false,
		"":                           false,
	} {
		if got := isLoopbackRelay(host); got != want {
			t.Errorf("isLoopbackRelay(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestSendEmailTrustsSMTPCAFile(t *testing.T) {
	for _, port := range []string{"25", "465"} {
		t.Run(port, func(t *testing.T) {
			trustRelay(t, x509.NewCertPool())
			cert, _ := relayCert(t, "smtp.example.test")
			relay := &tlsRelay{offerStartTLS: true, implicitTLS: port == "465", cert: cert}
			relay.install(t)
			cfg := relayConfig(net.JoinHostPort("smtp.example.test", port))
			cfg.Alerts.Email.SMTPCAFile = writeCAFile(t, cert)

			if err := SendEmail(cfg, "sub", "body"); err != nil {
				t.Fatalf("SendEmail: %v", err)
			}
			if connections, gotData, overTLS := relay.result(); connections != 1 || !gotData || !overTLS {
				t.Fatalf("connections=%d gotData=%v overTLS=%v, want one TLS delivery", connections, gotData, overTLS)
			}
		})
	}
}

func TestSendEmailCAFileKeepsSystemRoots(t *testing.T) {
	cert, pool := relayCert(t, "smtp.example.test")
	trustRelay(t, pool)
	other, _ := relayCert(t, "other.example.test")
	relay := &tlsRelay{offerStartTLS: true, cert: cert}
	relay.install(t)
	cfg := relayConfig("smtp.example.test:25")
	cfg.Alerts.Email.SMTPCAFile = writeCAFile(t, other)

	if err := SendEmail(cfg, "sub", "body"); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}
	if _, gotData, overTLS := relay.result(); !gotData || !overTLS {
		t.Fatalf("gotData=%v overTLS=%v, want delivery to a relay the system roots trust", gotData, overTLS)
	}
}

func TestSendEmailRefusesUnusableCAFile(t *testing.T) {
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "missing.pem"), "no certificate": notPEM} {
		t.Run(name, func(t *testing.T) {
			cert, pool := relayCert(t, "smtp.example.test")
			trustRelay(t, pool)
			relay := &tlsRelay{offerStartTLS: true, cert: cert}
			relay.install(t)
			cfg := relayConfig("smtp.example.test:25")
			cfg.Alerts.Email.SMTPCAFile = path

			err := SendEmail(cfg, "sub", "body")
			if err == nil || !strings.Contains(err.Error(), "smtp_ca_file") || !strings.Contains(err.Error(), path) {
				t.Fatalf("err = %v, want an smtp_ca_file error naming %s", err, path)
			}
			if _, gotData, _ := relay.result(); gotData {
				t.Fatal("alert was sent although the configured CA file is unusable")
			}
		})
	}
}

// A loopback relay keeps its plaintext retry when TLS cannot start, whatever
// the reason, as before the CA file existed.
func TestSendEmailLoopbackRelayFallsBackWithUnusableCAFile(t *testing.T) {
	cert, pool := relayCert(t, "localhost")
	trustRelay(t, pool)
	relay := &tlsRelay{offerStartTLS: true, cert: cert}
	relay.install(t)
	cfg := relayConfig("localhost:25")
	cfg.Alerts.Email.SMTPCAFile = filepath.Join(t.TempDir(), "missing.pem")

	if err := SendEmail(cfg, "sub", "body"); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}
	if connections, gotData, overTLS := relay.result(); connections != 2 || !gotData || overTLS {
		t.Fatalf("connections=%d gotData=%v overTLS=%v, want the plaintext retry", connections, gotData, overTLS)
	}
}

func TestSendEmailImplicitTLSOnPort465(t *testing.T) {
	cert, pool := relayCert(t, "smtp.example.test")
	trustRelay(t, pool)
	relay := &tlsRelay{implicitTLS: true, cert: cert}
	relay.install(t)

	if err := SendEmail(relayConfig("smtp.example.test:465"), "sub", "body"); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}
	connections, gotData, overTLS := relay.result()
	handshakes, sawStartTLS := relay.tlsResult()
	if connections != 1 || !gotData || !overTLS || handshakes != 1 || sawStartTLS {
		t.Fatalf("connections=%d gotData=%v overTLS=%v handshakes=%d starttls=%v, want one implicit TLS delivery",
			connections, gotData, overTLS, handshakes, sawStartTLS)
	}
}

func TestSendEmailImplicitTLSNeverFallsBack(t *testing.T) {
	for _, host := range []string{"smtp.example.test", "localhost"} {
		t.Run(host, func(t *testing.T) {
			trustRelay(t, x509.NewCertPool())
			cert, _ := relayCert(t, host)
			relay := &tlsRelay{implicitTLS: true, cert: cert}
			relay.install(t)

			err := SendEmail(relayConfig(net.JoinHostPort(host, "465")), "sub", "body")
			if err == nil || !strings.Contains(err.Error(), "certificate") {
				t.Fatalf("err = %v, want a certificate verification error", err)
			}
			if connections, gotData, _ := relay.result(); connections != 1 || gotData {
				t.Fatalf("connections=%d gotData=%v, want one refused connection and no retry", connections, gotData)
			}
		})
	}
}

func TestProbeSMTPRelayAppliesTheSendPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, addr string
		relay      func(cert *tls.Certificate) *tlsRelay
		trusted    bool
		wantErr    string
		handshakes int
	}{
		{"verified starttls", "smtp.example.test:25", func(c *tls.Certificate) *tlsRelay { return &tlsRelay{offerStartTLS: true, cert: c} }, true, "", 1},
		{"implicit tls", "smtp.example.test:465", func(c *tls.Certificate) *tlsRelay { return &tlsRelay{implicitTLS: true, cert: c} }, true, "", 1},
		{"plaintext loopback", "localhost:25", func(*tls.Certificate) *tlsRelay { return &tlsRelay{} }, false, "", 0},
		{"no starttls", "smtp.example.test:25", func(*tls.Certificate) *tlsRelay { return &tlsRelay{} }, false, "STARTTLS", 0},
		{"untrusted certificate", "smtp.example.test:25", func(c *tls.Certificate) *tlsRelay { return &tlsRelay{offerStartTLS: true, cert: c} }, false, "certificate", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, _, _ := net.SplitHostPort(tc.addr)
			cert, pool := relayCert(t, host)
			if !tc.trusted {
				pool = x509.NewCertPool()
			}
			trustRelay(t, pool)
			relay := tc.relay(cert)
			relay.install(t)

			err := ProbeSMTPRelay(relayConfig(tc.addr))
			if tc.wantErr == "" && err != nil {
				t.Fatalf("ProbeSMTPRelay: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			connections, gotData, _ := relay.result()
			handshakes, _ := relay.tlsResult()
			if connections != 1 || gotData || handshakes != tc.handshakes {
				t.Fatalf("connections=%d gotData=%v handshakes=%d, want one connection, no message, %d handshakes",
					connections, gotData, handshakes, tc.handshakes)
			}
		})
	}
}

func TestSendEmailReportsFailuresToTheHook(t *testing.T) {
	type report struct {
		relay string
		err   error
	}
	var reports []report
	SetEmailFailureHook(func(relay string, err error) { reports = append(reports, report{relay, err}) })
	t.Cleanup(func() { SetEmailFailureHook(nil) })
	relay := &tlsRelay{}
	relay.install(t)

	err := SendEmail(relayConfig("smtp.example.test:25"), "sub", "body")
	if err == nil {
		t.Fatal("SendEmail succeeded through a relay without STARTTLS")
	}
	if len(reports) != 1 || reports[0].relay != "smtp.example.test:25" || !errors.Is(reports[0].err, err) {
		t.Fatalf("reports = %+v, want the one failure for smtp.example.test:25", reports)
	}
	if err := SendEmail(relayConfig("localhost:25"), "sub", "body"); err != nil {
		t.Fatalf("SendEmail to loopback: %v", err)
	}
	if err := ProbeSMTPRelay(relayConfig("smtp.example.test:25")); err == nil {
		t.Fatal("ProbeSMTPRelay succeeded through a relay without STARTTLS")
	}
	if len(reports) != 1 {
		t.Fatalf("reports = %+v, want only the failed send reported", reports)
	}
}

func TestProbeDoesNotPublishReplyText(t *testing.T) {
	for _, reply := range []string{"554 fixture-marker", "fixture-marker"} {
		t.Run(reply, func(t *testing.T) {
			relay := &tlsRelay{greeting: reply}
			relay.install(t)
			err := ProbeSMTPRelay(relayConfig("smtp.example.test:25"))
			if err == nil || strings.Contains(err.Error(), "fixture-marker") {
				t.Fatal("probe must report a sanitized greeting error")
			}
		})
	}
}

func TestSendEmailHandlesFinalReply(t *testing.T) {
	for _, tc := range []struct {
		name, dataReply, quitReply string
		wantErr                    bool
	}{
		{"rejection", "554 fixture-marker", "", true},
		{"bad quit after acceptance", "", "421 fixture-marker", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := &tlsRelay{dataReply: tc.dataReply, quitReply: tc.quitReply}
			relay.install(t)
			var reports []error
			SetEmailFailureHook(func(_ string, err error) { reports = append(reports, err) })
			t.Cleanup(func() { SetEmailFailureHook(nil) })
			err := SendEmail(relayConfig("localhost:25"), "sub", "fixture-marker")
			if (err != nil) != tc.wantErr {
				t.Error("incorrect delivery status")
			}
			if tc.wantErr {
				if len(reports) != 1 || !strings.Contains(reports[0].Error(), "554") || strings.Contains(reports[0].Error(), "fixture-marker") {
					t.Error("hook must report only the rejection code and local context")
				}
			} else if len(reports) != 0 {
				t.Error("reported an accepted message as failed")
			}
			if n, got, _ := relay.result(); n != 1 || !got {
				t.Errorf("connections=%d gotData=%v, want one DATA transaction", n, got)
			}
		})
	}
}

func TestEmailHookHidesMalformedRelay(t *testing.T) {
	const addr = "smtp://fixture-marker@smtp.example.test:25"
	var got bool
	SetEmailFailureHook(func(relay string, err error) {
		got = true
		if strings.Contains(relay+err.Error(), "fixture-marker") {
			t.Error("hook exposed malformed relay")
		}
	})
	t.Cleanup(func() { SetEmailFailureHook(nil) })
	if err := SendEmail(relayConfig(addr), "sub", "body"); err == nil || !got {
		t.Fatal("missing failure")
	}
}

func TestPort465AliasesUseImplicitTLS(t *testing.T) {
	cert, pool := relayCert(t, "localhost")
	trustRelay(t, pool)
	relay := &tlsRelay{cert: cert, offerStartTLS: true}
	relay.install(t)
	// A plaintext SMTP greeting cannot establish implicit TLS.
	if err := SendEmail(relayConfig("localhost:0465"), "sub", "body"); err == nil {
		t.Error("accepted a STARTTLS session on port 465")
	}
	if n, got, _ := relay.result(); n != 1 || got {
		t.Errorf("connections=%d gotData=%v", n, got)
	}
}

func TestProbeUsesSenderIdentity(t *testing.T) {
	relay := &tlsRelay{wantHelloName: "node.example.test"}
	relay.install(t)
	cfg := relayConfig("localhost:25")
	cfg.Hostname = "node.example.test"
	if err := ProbeSMTPRelay(cfg); err != nil {
		t.Fatalf("relay refused EHLO: %v", err)
	}
}

func TestProbeBoundsRelayGreeting(t *testing.T) {
	relay := &tlsRelay{greeting: "220 " + strings.Repeat("x", 2<<20)}
	relay.install(t)
	if err := ProbeSMTPRelay(relayConfig("localhost:25")); err == nil {
		t.Fatal("probe accepted an oversized relay greeting")
	}
}

func TestPrivateRelayCAWithUnreadableSystemRoots(t *testing.T) {
	previous := smtpSystemRoots
	smtpSystemRoots = func() (*x509.CertPool, error) { return nil, os.ErrPermission }
	t.Cleanup(func() { smtpSystemRoots = previous })
	cert, _ := relayCert(t, "smtp.example.test")
	relay := &tlsRelay{implicitTLS: true, cert: cert}
	relay.install(t)
	cfg := relayConfig("smtp.example.test:465")
	if err := ProbeSMTPRelay(cfg); err == nil {
		t.Fatal("trusted a relay without any usable trust anchors")
	}
	cfg.Alerts.Email.SMTPCAFile = writeCAFile(t, cert)
	if err := ProbeSMTPRelay(cfg); err != nil {
		t.Fatalf("private CA did not verify relay: %v", err)
	}
}

func TestAlertEmailWithOverlongDetailsIsAccepted(t *testing.T) {
	relay := &tlsRelay{}
	relay.install(t)
	details := "Content: SetHandler " + strings.Repeat("x", 1200) + "\n.\n.dotted = 100%\ncaf\u00e9 \xff trailing "
	cfg := relayConfig("localhost:25")
	cfg.StatePath = t.TempDir()
	cfg.Alerts.MaxPerHour = 10
	cfg.Alerts.Email.Enabled = true
	if err := Dispatch(cfg, []Finding{
		{Severity: Critical, Check: "webshell", Message: "webshell found"},
		{Severity: High, Check: "htaccess_injection", Message: "handler", Details: details},
	}); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	msg, err := mail.ReadMessage(textproto.NewReader(bufio.NewReader(strings.NewReader(relay.received() + ".\r\n"))).DotReader())
	if err != nil {
		t.Fatalf("message does not parse: %v", err)
	}
	if got := msg.Header.Get("MIME-Version"); got != "1.0" {
		t.Errorf("MIME-Version = %q", got)
	}
	if got := msg.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
		t.Errorf("Content-Transfer-Encoding = %q", got)
	}
	if sent, dateErr := msg.Header.Date(); dateErr != nil || time.Since(sent).Abs() > time.Minute {
		t.Errorf("Date = %q: %v", msg.Header.Get("Date"), dateErr)
	}
	if got := msg.Header.Get("Message-ID"); !regexp.MustCompile(`^<[^<>@\s]+@[^<>@\s]+>$`).MatchString(got) {
		t.Errorf("Message-ID = %q", got)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil {
		t.Fatalf("body does not decode: %v", err)
	}
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	for _, want := range []string{"webshell found", strings.Repeat("x", 1200), "\n  .dotted = 100%\n", "caf\u00e9 \xff trailing"} {
		if !strings.Contains(text, want) {
			t.Errorf("decoded body lacks %.40q", want)
		}
	}
}

func TestSendEmailDeliversPastARefusedRecipient(t *testing.T) {
	for _, tc := range []struct {
		name       string
		reject     map[string]string
		delivered  bool
		wantReport []string
	}{
		{"first refused", map[string]string{"ops@example.com": "550 fixture-marker"}, true, []string{"ops@example.com", "550"}},
		{"last refused", map[string]string{"gone@example.com": "452 fixture-marker"}, true, []string{"gone@example.com", "452"}},
		{"all refused", map[string]string{"ops@example.com": "550 no", "gone@example.com": "550 no"}, false, []string{"smtp rcpt", "550"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := &tlsRelay{rejectRcpt: tc.reject}
			relay.install(t)
			var reports []string
			SetEmailFailureHook(func(_ string, err error) { reports = append(reports, err.Error()) })
			t.Cleanup(func() { SetEmailFailureHook(nil) })
			cfg := relayConfig("localhost:25")
			cfg.Alerts.Email.To = []string{"ops@example.com", "gone@example.com"}

			err := SendEmail(cfg, "sub", "body")
			if (err == nil) != tc.delivered {
				t.Errorf("err = %v, want delivered=%v", err, tc.delivered)
			}
			if _, got, _ := relay.result(); got != tc.delivered {
				t.Errorf("message accepted = %v, want %v", got, tc.delivered)
			}
			if len(reports) != 1 {
				t.Fatalf("reports = %q, want one", reports)
			}
			for _, want := range tc.wantReport {
				if !strings.Contains(reports[0], want) {
					t.Errorf("report %q lacks %q", reports[0], want)
				}
			}
			if strings.Contains(reports[0], "fixture-marker") {
				t.Errorf("report %q carries relay text", reports[0])
			}
		})
	}
}
