package intel

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/mailfwd/inventory"
)

// Real-shape exim_mainlog deferral lines. IPs use RFC 5737 documentation
// ranges: 198.51.100.0/24 stands in for the server's outbound IP, 203.0.113.0/24
// for the remote MX.
const (
	yahooTSS04 = `2026-06-07 10:15:23 1uXyZ1-000ABC-2A == user@yahoo.com R=dkim_lookuphost T=remote_smtp defer (-46) H=mta7.am0.yahoodns.net [203.0.113.40]: SMTP error from remote mail server after end of data: 421 4.7.0 [TSS04] Messages from 198.51.100.7 temporarily deferred due to user complaints`

	gmailRate = `2026-06-07 11:02:55 1uXz00-000DEF-9C == someone@gmail.com R=dkim_lookuphost T=remote_smtp defer (-53) H=gmail-smtp-in.l.google.com [203.0.113.41]: SMTP error from remote mail server after end of data: 421-4.7.28 [198.51.100.7      15] Our system has detected an unusual rate of unsolicited mail`

	spamhausBlock = `2026-06-07 09:30:01 1uXw11-000AAA-1B == contact@partner.example R=dkim_lookuphost T=remote_smtp defer (-1) H=mx.partner.example [203.0.113.99]: SMTP error from remote mail server after RCPT TO: 421 4.7.1 Service unavailable; client host [198.51.100.8] blocked using zen.spamhaus.org`

	greylistNoHost = `2026-06-07 12:00:00 1uXg00-000GGG-1A == user@yahoo.com R=dkim_lookuphost T=remote_smtp defer (-53): host mta7.am0.yahoodns.net [203.0.113.40] said: 451 4.7.1 Greylisted, try again later`

	// Non-deferral lines that must never be parsed as deferrals.
	deliveryLine = `2026-06-07 10:00:00 1uXa00-000111-22 => user@example.com R=dnslookup T=remote_smtp H=mx.example.com [203.0.113.1]`
	arrivalLine  = `2026-06-07 10:00:00 1uXb00-000222-33 <= sender@local.example H=localhost [127.0.0.1] P=esmtp S=1234`
	failureLine  = `2026-06-07 10:00:00 1uXc00-000333-44 ** nobody@nx.example R=dnslookup T=remote_smtp: host mx.nx.example [203.0.113.2]: 550 No such user`
)

func TestParseDeferralLineYahoo(t *testing.T) {
	d, ok := parseDeferralLine(yahooTSS04)
	if !ok {
		t.Fatal("yahoo TSS04 line not parsed as a deferral")
	}
	if d.Recipient != "user@yahoo.com" {
		t.Errorf("recipient = %q, want user@yahoo.com", d.Recipient)
	}
	if d.Domain != "yahoo.com" {
		t.Errorf("domain = %q, want yahoo.com", d.Domain)
	}
	if d.Provider != inventory.ProviderYahoo {
		t.Errorf("provider = %q, want yahoo", d.Provider)
	}
	if d.RemoteHost != "mta7.am0.yahoodns.net" {
		t.Errorf("remote host = %q", d.RemoteHost)
	}
	if d.RemoteIP != "203.0.113.40" {
		t.Errorf("remote ip = %q, want 203.0.113.40", d.RemoteIP)
	}
	if d.OutboundIP != "198.51.100.7" {
		t.Errorf("outbound ip = %q, want 198.51.100.7 (the throttled sender)", d.OutboundIP)
	}
	if d.SMTPCode != "421" {
		t.Errorf("smtp code = %q, want 421", d.SMTPCode)
	}
	if d.ReasonCode != "TSS04" {
		t.Errorf("reason code = %q, want TSS04", d.ReasonCode)
	}
	if d.Time.IsZero() {
		t.Error("timestamp not parsed")
	}
}

func TestParseDeferralLineGmail(t *testing.T) {
	d, ok := parseDeferralLine(gmailRate)
	if !ok {
		t.Fatal("gmail rate line not parsed as a deferral")
	}
	if d.Provider != inventory.ProviderGmail {
		t.Errorf("provider = %q, want gmail", d.Provider)
	}
	if d.RemoteIP != "203.0.113.41" {
		t.Errorf("remote ip = %q, want 203.0.113.41", d.RemoteIP)
	}
	if d.OutboundIP != "198.51.100.7" {
		t.Errorf("outbound ip = %q, want 198.51.100.7 (bracketed sender, not the MX)", d.OutboundIP)
	}
	if d.SMTPCode != "421" {
		t.Errorf("smtp code = %q, want 421", d.SMTPCode)
	}
	// No bracketed [CODE]; the keyword classifier should label the rate limit.
	if d.ReasonCode != "rate_limit" {
		t.Errorf("reason = %q, want rate_limit", d.ReasonCode)
	}
}

func TestParseDeferralLineSpamhaus(t *testing.T) {
	d, ok := parseDeferralLine(spamhausBlock)
	if !ok {
		t.Fatal("spamhaus line not parsed as a deferral")
	}
	if d.Provider != inventory.ProviderExternal {
		t.Errorf("provider = %q, want external", d.Provider)
	}
	if d.RemoteIP != "203.0.113.99" {
		t.Errorf("remote ip = %q, want 203.0.113.99", d.RemoteIP)
	}
	if d.OutboundIP != "198.51.100.8" {
		t.Errorf("outbound ip = %q, want 198.51.100.8 (blocked client host)", d.OutboundIP)
	}
	if d.ReasonCode != "spamhaus" {
		t.Errorf("reason = %q, want spamhaus", d.ReasonCode)
	}
}

func TestParseDeferralLineWithoutHostDoesNotAttributeMXIP(t *testing.T) {
	d, ok := parseDeferralLine(greylistNoHost)
	if !ok {
		t.Fatal("greylist line without H= not parsed as a deferral")
	}
	if d.RemoteIP != "" {
		t.Errorf("remote ip = %q, want empty without H= boundary", d.RemoteIP)
	}
	if d.OutboundIP != "" {
		t.Errorf("outbound ip = %q, want empty so MX IP is not misattributed", d.OutboundIP)
	}
	if d.SMTPCode != "451" {
		t.Errorf("smtp code = %q, want 451", d.SMTPCode)
	}
	if d.ReasonCode != "greylist" {
		t.Errorf("reason = %q, want greylist", d.ReasonCode)
	}
}

func TestParseDeferralLineDoesNotReadSMTPCodeFromDottedLiteral(t *testing.T) {
	line := `2026-06-07 12:30:00 1uXd00-000DDD-1A == user@yahoo.com R=dkim_lookuphost T=remote_smtp defer (-46) H=mta7.am0.yahoodns.net [203.0.113.40]: SMTP error from remote mail server after end of data: client 400.300.2.1 was checked before provider returned 421 4.7.0 messages from 198.51.100.7 temporarily deferred`
	d, ok := parseDeferralLine(line)
	if !ok {
		t.Fatal("line not parsed as a deferral")
	}
	if d.SMTPCode != "421" {
		t.Errorf("smtp code = %q, want 421, not the invalid dotted address fragment", d.SMTPCode)
	}
	if d.OutboundIP != "198.51.100.7" {
		t.Errorf("outbound ip = %q, want 198.51.100.7", d.OutboundIP)
	}
}

func TestParseDeferralLineRejectsTLSBracketAsReason(t *testing.T) {
	line := `2026-06-07 12:45:00 1uXt00-000TTT-1A == user@yahoo.com R=dkim_lookuphost T=remote_smtp defer (-46) H=mta7.am0.yahoodns.net [203.0.113.40]: SMTP error from remote mail server after end of data: 421 4.7.0 [TLS1] handshake failed for messages from 198.51.100.7`
	d, ok := parseDeferralLine(line)
	if !ok {
		t.Fatal("line not parsed as a deferral")
	}
	if d.ReasonCode != "" {
		t.Errorf("reason code = %q, want empty because TLS bracket tokens are not provider reasons", d.ReasonCode)
	}
}

func TestParseDeferralLineValidatesRemoteIP(t *testing.T) {
	line := `2026-06-07 13:00:00 1uXi00-000III-1A == user@yahoo.com R=dkim_lookuphost T=remote_smtp defer (-46) H=mta7.am0.yahoodns.net [999.999.999.999]: SMTP error from remote mail server after end of data: 421 4.7.0 [TSS04] messages from 198.51.100.7 temporarily deferred`
	d, ok := parseDeferralLine(line)
	if !ok {
		t.Fatal("line not parsed as a deferral")
	}
	if d.RemoteIP != "" {
		t.Errorf("remote ip = %q, want empty for invalid IP literal", d.RemoteIP)
	}
	if d.OutboundIP != "198.51.100.7" {
		t.Errorf("outbound ip = %q, want 198.51.100.7", d.OutboundIP)
	}
}

func TestParseDeferralLineRejectsNonDeferrals(t *testing.T) {
	for name, line := range map[string]string{
		"delivery":  deliveryLine,
		"arrival":   arrivalLine,
		"failure":   failureLine,
		"blank":     "",
		"garbage":   "not a log line at all",
		"truncated": "2026-06-07 10:00:00 1uXd00-000444-55 ==",
	} {
		if _, ok := parseDeferralLine(line); ok {
			t.Errorf("%s line was wrongly parsed as a deferral", name)
		}
	}
}

func TestBuildReportAggregatesProvidersAndIPs(t *testing.T) {
	lines := []string{
		yahooTSS04,    // yahoo, outbound .7, TSS04
		yahooTSS04,    // yahoo, outbound .7, TSS04 (repeat)
		gmailRate,     // gmail, outbound .7, rate_limit
		spamhausBlock, // external, outbound .8, spamhaus
		deliveryLine,  // ignored
	}
	rep := BuildReport(lines)

	if rep.Deferrals != 4 {
		t.Fatalf("deferrals = %d, want 4 (delivery line ignored)", rep.Deferrals)
	}

	// Providers sorted by deferral count desc: yahoo(2) first.
	if len(rep.Providers) != 3 {
		t.Fatalf("provider rollups = %d, want 3", len(rep.Providers))
	}
	if rep.Providers[0].Provider != "yahoo" || rep.Providers[0].Deferrals != 2 {
		t.Errorf("top provider = %+v, want yahoo x2", rep.Providers[0])
	}
	if len(rep.Providers[0].Reasons) != 1 || rep.Providers[0].Reasons[0].Code != "TSS04" || rep.Providers[0].Reasons[0].Count != 2 {
		t.Errorf("yahoo reasons = %+v, want TSS04 x2", rep.Providers[0].Reasons)
	}

	// Outbound IPs: .7 has 3 deferrals (2 yahoo + 1 gmail), .8 has 1.
	if len(rep.OutboundIPs) != 2 {
		t.Fatalf("outbound ip rollups = %d, want 2", len(rep.OutboundIPs))
	}
	top := rep.OutboundIPs[0]
	if top.IP != "198.51.100.7" || top.Deferrals != 3 {
		t.Errorf("top outbound ip = %+v, want 198.51.100.7 x3", top)
	}
	// .7 is deferred by two providers (yahoo + gmail).
	if len(top.Providers) != 2 {
		t.Errorf("top ip providers = %+v, want 2 distinct", top.Providers)
	}
}

func TestBuildReportEmpty(t *testing.T) {
	rep := BuildReport(nil)
	if rep.Deferrals != 0 {
		t.Errorf("deferrals = %d, want 0", rep.Deferrals)
	}
	if rep.Providers == nil || rep.OutboundIPs == nil {
		t.Error("rollups must be non-nil empty slices, not nil")
	}
}

// boundText truncates attacker-influenced deferral text; a multi-byte rune
// straddling the byte limit must not be split into invalid UTF-8.
func TestBoundTextTruncatesOnRuneBoundary(t *testing.T) {
	// 239 ASCII bytes then a 3-byte rune crosses the 240-byte cap.
	prefix := strings.Repeat("a", maxTextLen-1)
	s := prefix + "世界"
	got := boundText(s)
	if !utf8.ValidString(got) {
		t.Fatalf("boundText produced invalid UTF-8: %q", got)
	}
	if len(got) > maxTextLen {
		t.Fatalf("boundText length = %d, want <= %d", len(got), maxTextLen)
	}
	if got != prefix {
		t.Fatalf("boundText = %q, want crossing rune removed", got)
	}
}

func TestBoundTextReplacesInvalidUTF8BeforeTruncating(t *testing.T) {
	prefix := strings.Repeat("a", maxTextLen-2)
	got := boundText(prefix + "\xff世界")
	want := prefix + "?"
	if !utf8.ValidString(got) {
		t.Fatalf("boundText produced invalid UTF-8: %q", got)
	}
	if got != want {
		t.Fatalf("boundText = %q, want %q", got, want)
	}
}

// A provider's MX names it even when the recipient's domain does not, so a
// business domain hosted at Google or Microsoft rolls up under that provider.
// The recipient domain decides only when the MX is absent or unknown. The
// window spans the first and last log lines that carry a time, deferral or
// not.
func TestDeferralsWindowAndMXClassification(t *testing.T) {
	lines := []string{
		`2026-10-20 08:00:00 1tQa00-000AAA-01 <= sender@example.com U=exampleuser P=local S=900`,
		`2026-10-20 08:05:00 1tQa00-000AAA-01 == user@example.net R=dkim_lookuphost T=remote_smtp defer (-44) H=alt1.aspmx.l.google.com [203.0.113.41]: SMTP error from remote mail server after RCPT TO:<user@example.net>: 421-4.7.28 [198.51.100.7] Our system has detected an unusual rate of unsolicited mail`,
		`2026-10-20 08:30:00 1tQb00-000BBB-02 == info@example.net R=dkim_lookuphost T=remote_smtp defer (-44) H=example-net.mail.protection.outlook.com [203.0.113.42]: SMTP error from remote mail server after RCPT TO:<info@example.net>: 451 4.7.500 Server busy. Please try again later from [198.51.100.7]`,
		`2026-10-20 08:40:00 1tQc00-000CCC-03 == sales@example.net R=dkim_lookuphost T=remote_smtp defer (-46) H=mta6.am0.yahoodns.net [203.0.113.40]: SMTP error from remote mail server after end of data: 421 4.7.0 [TSS04] Messages from 198.51.100.7 temporarily deferred`,
		`2026-10-20 08:50:00 1tQd00-000DDD-04 == user@yahoo.com R=dkim_lookuphost T=remote_smtp defer (-53): retry time not reached`,
		`2026-10-20 09:00:00 1tQe00-000EEE-05 == user@gmail.com R=dkim_lookuphost T=remote_smtp defer (-44) H=mx.example.com [203.0.113.9]: SMTP error from remote mail server after RCPT TO:<user@gmail.com>: 451 greylisted`,
		`2026-10-20 09:10:00 1tQf00-000FFF-06 == user@example.net R=dkim_lookuphost T=remote_smtp defer (-44) H=google.com.example.net [203.0.113.10]: SMTP error from remote mail server after RCPT TO:<user@example.net>: 451 greylisted`,
		`2026-10-20 09:50:00 1tQg00-000GGG-07 => user@example.com R=dnslookup T=remote_smtp H=mx.example.com [203.0.113.1]`,
		`not a log line`,
	}

	rep := BuildReport(lines)

	got := map[string]int{}
	for _, p := range rep.Providers {
		got[p.Provider] = p.Deferrals
	}
	want := map[string]int{
		string(inventory.ProviderGmail):    2, // aspmx MX; gmail.com recipient behind an unknown MX
		string(inventory.ProviderOutlook):  1,
		string(inventory.ProviderYahoo):    2, // yahoodns MX; yahoo.com recipient with no MX
		string(inventory.ProviderExternal): 1, // a look-alike host is not Google
	}
	if len(got) != len(want) {
		t.Errorf("providers = %v, want %v", got, want)
	}
	for p, n := range want {
		if got[p] != n {
			t.Errorf("provider %s: %d deferrals, want %d (all: %v)", p, got[p], n, got)
		}
	}
	if rep.Deferrals != 6 {
		t.Errorf("deferrals = %d, want 6", rep.Deferrals)
	}

	start := time.Date(2026, 10, 20, 8, 0, 0, 0, time.Local)
	end := time.Date(2026, 10, 20, 9, 50, 0, 0, time.Local)
	if !rep.WindowStart.Equal(start) || !rep.WindowEnd.Equal(end) {
		t.Errorf("window = %v .. %v, want %v .. %v", rep.WindowStart, rep.WindowEnd, start, end)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"window_start":`, `"window_end":`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("report JSON lacks %s: %s", key, raw)
		}
	}
	if empty, _ := json.Marshal(BuildReport(nil)); strings.Contains(string(empty), "window_") {
		t.Errorf("an empty report sends a window: %s", empty)
	}
}

// lines is how many log lines the report read, deferrals or not, so the page
// can say what window its numbers cover.
func TestBuildReportCountsLinesRead(t *testing.T) {
	lines := []string{arrivalLine, yahooTSS04, deliveryLine, "not a log line", gmailRate}
	rep := BuildReport(lines)
	if rep.Lines != len(lines) {
		t.Errorf("lines = %d, want %d", rep.Lines, len(lines))
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"lines":5`) {
		t.Errorf("report JSON lacks lines: %s", raw)
	}
	if empty, _ := json.Marshal(BuildReport(nil)); !strings.Contains(string(empty), `"lines":0`) {
		t.Errorf("an empty report leaves out lines: %s", empty)
	}
}

// Exim's +pid log selector and log_timezone put a PID and a zone between the
// time and the message ID; deferrals in either form still count.
func TestParseDeferralLineWithZoneAndPID(t *testing.T) {
	const tail = ` 1tAbCd-000123-Ab == bob@yahoo.com R=dkim_lookuphost T=remote_smtp defer (-46) H=mta7.am0.yahoodns.net [203.0.113.40]: SMTP error from remote mail server after end of data: 421 4.7.0 [TSS04] Messages from 198.51.100.7 temporarily deferred`
	for _, prefix := range []string{
		"2026-06-07 10:15:23 [12345]",
		"2026-06-07 10:15:23 +0300",
		"2026-06-07 10:15:23 +0300 [12345]",
	} {
		d, ok := parseDeferralLine(prefix + tail)
		if !ok {
			t.Errorf("%s: deferral not parsed", prefix)
			continue
		}
		if d.Recipient != "bob@yahoo.com" || d.ReasonCode != "TSS04" {
			t.Errorf("%s: recipient, reason = %q, %q", prefix, d.Recipient, d.ReasonCode)
		}
		if strings.Contains(prefix, "+0300") && !d.Time.Equal(time.Date(2026, 6, 7, 7, 15, 23, 0, time.UTC)) {
			t.Errorf("%s: time = %v, want 07:15:23 UTC", prefix, d.Time)
		}
	}
}

const (
	outlookS775  = `2026-06-07 10:05:00 1uXo00-000S75-1A == user@outlook.example R=dkim_lookuphost T=remote_smtp defer (-45) H=victim-example.mail.protection.outlook.com [203.0.113.42]: SMTP error from remote mail server after pipelined MAIL FROM:<real@victim.example> SIZE=1234: 451 4.7.650 The mail server [198.51.100.20] has been temporarily rate limited due to IP reputation. For e-mail delivery information, see https://aka.ms/postmaster (S775)`
	spamhausFail = `2026-06-07 10:06:00 1uXf00-000SPH-1A ** contact@partner.example R=dkim_lookuphost T=remote_smtp H=mx.partner.example [203.0.113.99]: SMTP error from remote mail server after RCPT TO:<contact@partner.example>: 554 5.7.1 Service unavailable; client host [198.51.100.20] blocked using zen.spamhaus.org`
)

func TestParseOutcomeMarksReputation(t *testing.T) {
	cases := []struct {
		name, line, id, ip string
		reputation         bool
	}{
		{"microsoft rate limit", outlookS775, "1uXo00-000S75-1A", "198.51.100.20", true},
		{"gmail unusual rate", gmailRate, "1uXz00-000DEF-9C", "198.51.100.7", true},
		{"spamhaus deferral", spamhausBlock, "1uXw11-000AAA-1B", "198.51.100.8", true},
		{"spamhaus failure", spamhausFail, "1uXf00-000SPH-1A", "198.51.100.20", true},
		{"yahoo complaints", yahooTSS04, "1uXyZ1-000ABC-2A", "198.51.100.7", false},
		{"greylist", greylistNoHost, "1uXg00-000GGG-1A", "", false},
		{"no such user", failureLine, "1uXc00-000333-44", "", false},
	}
	for _, c := range cases {
		d, ok := ParseOutcome(c.line)
		if !ok || d.MessageID != c.id || d.OutboundIP != c.ip || d.Reputation != c.reputation {
			t.Errorf("%s: ParseOutcome = %+v, %v", c.name, d, ok)
		}
	}
	if _, ok := ParseOutcome(`2026-06-07 10:00:00 1uXc00-000333-44 <= a@victim.example H=x [192.0.2.1] P=esmtpa`); ok {
		t.Error("an arrival parsed as an outcome")
	}
	// The deferral report still reads deferrals only.
	if _, ok := parseDeferralLine(spamhausFail); ok {
		t.Error("a failure counted as a deferral")
	}
}

func TestReputationUsesProviderReply(t *testing.T) {
	for _, tc := range []struct {
		name, line, ip string
		reputation     bool
	}{
		{"envelope address", strings.Replace(outlookS775, "real@victim.example", "192.0.2.7@victim.example", 1), "198.51.100.20", true},
		{"envelope keyword", strings.Replace(strings.Replace(outlookS775, "real@victim.example", "blocked@victim.example", 1), "temporarily rate limited due to IP reputation", "unable to deliver", 1), "198.51.100.20", false},
		{"IPv6 refusal", strings.Replace(outlookS775, "198.51.100.20", "2001:db8::20", 1), "2001:db8::20", true},
		{"provider lookup URL", strings.Replace(outlookS775, "[198.51.100.20]", "https://lookup.example/ip/198.51.100.20", 1), "198.51.100.20", true},
	} {
		d, ok := ParseOutcome(tc.line)
		if !ok || d.OutboundIP != tc.ip || d.Reputation != tc.reputation {
			t.Errorf("%s: address %q, reputation %t", tc.name, d.OutboundIP, d.Reputation)
		}
	}
}

// Exim writes connection fields between the server's address and the colon
// that starts the error. They must not hide the refusal.
func TestParseOutcomeReadsConnectionFields(t *testing.T) {
	const host = "H=mx.partner.example [203.0.113.99]"
	for _, fields := range []string{
		` X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=yes:`,
		` X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=yes DN="/O=Example \"Mail\"/CN=mx.partner.example":`,
		` X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=yes :`,
		` X=TLS1.2:ECDHE-RSA-AES256-GCM-SHA384:256 CV=no DN="/C=XX/O=Example: Mail [192.0.2.1]/CN=mx.partner.example":`,
		`:25 X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=dane:`,
		` I=[198.51.100.9]:41000 TFO* DS X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=yes:`,
		` :`,
	} {
		for name, base := range map[string]string{"failure": spamhausFail, "deferral": strings.Replace(spamhausFail, " ** ", " == ", 1)} {
			line := strings.Replace(base, host+":", host+fields, 1)
			d, ok := ParseOutcome(line)
			if !ok || d.OutboundIP != "198.51.100.20" || d.RemoteHost != "mx.partner.example" || d.RemoteIP != "203.0.113.99" ||
				!d.Reputation || d.SMTPCode != "554" || !strings.HasPrefix(d.Text, "SMTP error from remote mail server ") {
				t.Errorf("%s with %q: %+v, %v", name, fields, d, ok)
			}
		}
	}
	// Without the colon there is no error text to read an address from.
	line := strings.Replace(spamhausFail, host+":", host+" CV=yes", 1)
	if d, _ := ParseOutcome(line); d.OutboundIP != "" {
		t.Errorf("address %q read without an error boundary", d.OutboundIP)
	}
}
