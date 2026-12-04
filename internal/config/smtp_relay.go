package config

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
)

const invalidSMTPRelay = "expected an SMTP relay host and port"

// SMTPRelayAddress returns a host and numeric port safe for dialing and
// diagnostics, or an empty string for invalid input. A pasted URL or
// credentials must never reach alert sinks.
func SMTPRelayAddress(raw string) string {
	host, port, ok := hostPortDialTarget(raw)
	if !ok {
		return ""
	}
	name := host
	if ip, err := netip.ParseAddr(host); err == nil {
		name = ip.Zone()
	}
	if name != "" && !smtpRelayName.MatchString(name) {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

var smtpRelayName = regexp.MustCompile(`^[\pL\pN._-]+$`)
