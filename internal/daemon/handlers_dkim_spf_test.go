package daemon

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestParseDKIMFailure(t *testing.T) {
	tests := []struct {
		line   string
		domain string
	}{
		{"2026-04-04 10:00:00 DKIM: signing failed for example.com: no key", "example.com"},
		{"2026-04-04 10:00:00 DKIM: signing failed for sub.domain.org: DNS lookup error", "sub.domain.org"},
		{"2026-04-04 10:00:00 normal log line without DKIM failure", ""},
		{"2026-04-04 10:00:00 DKIM: d=example.com s=selector verified OK", ""},
	}
	for _, tt := range tests {
		got := parseDKIMFailureDomain(tt.line)
		if got != tt.domain {
			t.Errorf("parseDKIMFailureDomain(%q) = %q, want %q", tt.line, got, tt.domain)
		}
	}
}

func TestParseSPFDMARCRejection(t *testing.T) {
	resetReputationState()
	t.Cleanup(resetReputationState)
	const arrived = "2026-04-04 10:15:20 1abc23-000456-AB <= sender@sender.example U=sender P=local S=1200"
	const failed = "2026-04-04 10:15:23 1abc23-000456-AB ** "
	tests := []struct {
		name         string
		arrival      string
		line         string
		senderDomain string
		reasonPrefix string
	}{
		{
			"refused after RCPT", arrived,
			failed + `user@remote.example R=dkim_lookuphost T=dkim_remote_smtp H=mx.remote.example [203.0.113.5] : SMTP error from remote mail server after RCPT TO:<user@remote.example>: 550 5.7.23 SPF validation failed`,
			"sender.example", "SMTP error from remote mail server",
		},
		{
			"forwarded without F=", "2026-04-04 10:15:20 1abc23-000456-AB <= news@outside.example H=mx.outside.example [203.0.113.9]:25 P=esmtps S=1200",
			failed + `final@remote.example (box@local.example) <box@local.example> R=dkim_lookuphost T=dkim_remote_smtp H=mx.remote.example [203.0.113.5] : SMTP error from remote mail server after end of data: 550-5.7.25 [203.0.113.193] The IP address sending this message does not have a PTR record`,
			"outside.example", "SMTP error from remote mail server",
		},
		{
			"forwarded with F=", "",
			failed + `final@remote.example (box@local.example, all@local.example) <box@local.example> F=<news@outside.example> P=<news@outside.example> R=dkim_lookuphost T=dkim_remote_smtp H=mx.remote.example [203.0.113.5] : SMTP error from remote mail server after end of data: 550 5.7.26 did not pass`,
			"outside.example", "SMTP error from remote mail server",
		},
		{
			"F= wins over the arrival", arrived,
			failed + `user@remote.example F=<other@logged.example> R=dkim_lookuphost : 550 5.7.26 This message does not have authentication`,
			"logged.example", "550 5.7.26",
		},
		{
			"quoted recipient cannot name the sender", arrived,
			failed + `"x F=<a@forged.example> : SPF"@remote.example R=dkim_lookuphost : 550 5.7.1 SPF check failed.`,
			"sender.example", "550 5.7.1",
		},
		{
			"text after the router cannot name the sender", arrived,
			failed + `user@remote.example R=dkim_lookuphost H=mx.remote.example [203.0.113.5] F=<a@forged.example> : 550 SPF fail <b@forged.example> : see policy`,
			"sender.example", "550 SPF fail",
		},
		{
			"unknown sender", "",
			failed + `user@remote.example R=dkim_lookuphost : 550 5.7.23 SPF fail for <user@remote.example>`,
			"", "",
		},
		{
			"bounce has no sender", "2026-04-04 10:15:20 1abc23-000456-AB <= <> R=1abc22-000455-AA U=mailnull P=local S=1200",
			failed + `user@remote.example F=<> R=dkim_lookuphost : 550 5.7.23 SPF fail`,
			"", "",
		},
		{
			"subject text is not a failure", "",
			`2026-04-04 10:15:23 1abc23-000456-AB <= a@sender.example H=mx.example [203.0.113.5] P=esmtps T="x ** y@remote.example F=<b@forged.example> : SPF fail"`,
			"", "",
		},
		{
			"Successful delivery", arrived,
			`2026-04-04 10:15:23 1abc23-000456-AB => user@example.com R=lookuphost T=remote_smtp`,
			"", "",
		},
		{
			"Non-SPF rejection", arrived,
			failed + `user@example.com F=<sender@domain.example> R=dkim_lookuphost : 550 5.1.1 Mailbox not found`,
			"", "",
		},
		{
			"No reason", arrived,
			failed + `admin@example.net R=virtual_aliases :`,
			"", "",
		},
		{
			"Generic 5.7.1 without SPF/DMARC keywords", arrived,
			failed + `user@example.com F=<sender@test.example> R=dkim_lookuphost : 550 5.7.1 Relaying denied`,
			"", "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetReputationState()
			if tt.arrival != "" {
				parseEximLogLine(tt.arrival, &config.Config{})
			}
			domain, reason := parseSPFDMARCRejection(tt.line)
			if domain != tt.senderDomain {
				t.Errorf("domain = %q, want %q", domain, tt.senderDomain)
			}
			if tt.reasonPrefix != "" && !strings.HasPrefix(reason, tt.reasonPrefix) {
				t.Errorf("reason = %q, want prefix %q", reason, tt.reasonPrefix)
			}
			if tt.senderDomain == "" && reason != "" {
				t.Errorf("reason should be empty when domain is empty, got %q", reason)
			}
		})
	}
}

func TestIsSPFDMARCRelated(t *testing.T) {
	tests := []struct {
		reason  string
		related bool
	}{
		{"550 5.7.23 SPF validation failed", true},
		{"DMARC policy rejection", true},
		{"550 5.7.25 does not pass DMARC", true},
		{"550 5.7.26 fails authentication checks", true},
		{"SPF check failed", true},
		{"dkim alignment failure", true},
		{"550 5.7.1 Relaying denied", false},
		{"550 5.7.1 Message rejected content", false},
		{"550 5.1.1 Mailbox not found", false},
		{"Connection timed out", false},
		{"", false},
		{"550 5.7.1 PTR record missing SPF fails", true}, // 5.7.1 with SPF keyword
	}
	for _, tt := range tests {
		t.Run(tt.reason, func(t *testing.T) {
			got := isSPFDMARCRelated(tt.reason)
			if got != tt.related {
				t.Errorf("isSPFDMARCRelated(%q) = %v, want %v", tt.reason, got, tt.related)
			}
		})
	}
}
