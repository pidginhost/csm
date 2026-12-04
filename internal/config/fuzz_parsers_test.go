package config

import (
	"strings"
	"testing"
)

func FuzzSMTPRelayAddress(f *testing.F) {
	for _, addr := range []string{"localhost:smtp", "smtp.example.test:0465", "[2001:db8::1%eth0]:25", "user@smtp.example.test:25", "smtp://user@example.test:25"} {
		f.Add(addr)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		addr := SMTPRelayAddress(raw)
		if addr == "" {
			return
		}
		if SMTPRelayAddress(addr) != addr || strings.ContainsAny(addr, "/@?#\\ \r\n\t") {
			t.Fatal("normalized relay must be a stable, printable host and port")
		}
	})
}
