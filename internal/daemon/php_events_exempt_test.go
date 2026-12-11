package daemon

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phpshield"
)

func shieldExemptHomes(script string) bool {
	return phpshield.ExemptHome([]string{"/home/alice"}, script) != ""
}

// An exempt account's would-be block is recorded without its source address,
// so it never drives an IP response against the site's visitors.
func TestPHPShieldExemptEventIsWarningWithoutSourceIP(t *testing.T) {
	for event, check := range map[string]string{
		"EXEMPT_BLOCK_PATH":     "php_shield_block",
		"EXEMPT_BLOCK_WEBSHELL": "php_shield_webshell",
	} {
		line := "[2026-12-10 10:00:00] " + event + " sha256=- ip=203.0.113.9 script=/home/alice/public_html/wp-content/uploads/x.php uri=/x ua=test details=d"
		f, quiet := parsePHPShieldEventLine(line, shieldExemptHomes)
		if f == nil || quiet {
			t.Fatalf("%s: finding=%v quiet=%v, want a visible finding", event, f, quiet)
		}
		if f.Check != check || f.Severity != alert.Warning || f.SourceIP != "" {
			t.Fatalf("%s: check=%s severity=%v ip=%q, want %s Warning without source IP", event, f.Check, f.Severity, f.SourceIP, check)
		}
		if !strings.Contains(f.Message, "exempt") || !strings.Contains(f.Details, "IP: 203.0.113.9") {
			t.Fatalf("%s: message=%q details=%q, want exemption named and client kept in details", event, f.Message, f.Details)
		}
	}
}

// Every event field can be forged by tenant PHP. A claim of exemption that
// CSM's own list does not back is a script that ran unblocked.
func TestPHPShieldExemptEventOutsideListIsCritical(t *testing.T) {
	for _, script := range []string{
		"/home/bob/public_html/wp-content/uploads/x.php",
		"/home/alice2/public_html/wp-content/uploads/x.php",
		"/home/alice/../bob/public_html/wp-content/uploads/x.php",
	} {
		line := "[2026-12-10 10:00:00] EXEMPT_BLOCK_PATH sha256=- ip=203.0.113.9 script=" + script + " uri=/x ua=test details=d"
		f, _ := parsePHPShieldEventLine(line, shieldExemptHomes)
		if f == nil || f.Check != "php_shield_block" || f.Severity != alert.Critical || f.SourceIP != "203.0.113.9" {
			t.Fatalf("%s: finding=%+v, want Critical php_shield_block with source IP", script, f)
		}
	}
	f, _ := parsePHPShieldEventLine("[2026-12-10 10:00:00] EXEMPT_BLOCK_WEBSHELL sha256=- ip=203.0.113.9 script=/home/bob/s.php uri=/s.php ua=t details=d", shieldExemptHomes)
	if f == nil || f.Check != "php_shield_webshell" || f.Severity != alert.Critical || f.SourceIP != "203.0.113.9" {
		t.Fatalf("webshell finding=%+v, want Critical php_shield_webshell with source IP", f)
	}
}

func TestProcessPHPShieldEventPacketUsesExemptHomes(t *testing.T) {
	alerts := make(chan alert.Finding, 1)
	line := "[2026-12-10 10:00:00] EXEMPT_BLOCK_PATH sha256=- ip=203.0.113.9 script=/home/alice/public_html/wp-content/uploads/x.php uri=/x ua=t details=d"
	if _, err := processPHPShieldEventPacket([]byte(line), filepath.Join(t.TempDir(), "events.log"), shieldExemptHomes, alerts); err != nil {
		t.Fatal(err)
	}
	if f := <-alerts; f.Severity != alert.Warning || f.SourceIP != "" {
		t.Fatalf("finding = %+v, want exempt Warning", f)
	}
}

func TestShieldExemptEventRequiresProducerScriptField(t *testing.T) {
	line := "[2026-01-02 03:04:05] EXEMPT_BLOCK_PATH sha256=- ip=192.0.2.1 uri=/index.php ua=test script=/home/alice/index.php details=test"
	f, quiet := parsePHPShieldEventLine(line, shieldExemptHomes)
	if quiet || f == nil || f.Severity != alert.Critical || f.SourceIP != "192.0.2.1" {
		t.Fatalf("misplaced script field lowered severity: %+v", f)
	}
}
