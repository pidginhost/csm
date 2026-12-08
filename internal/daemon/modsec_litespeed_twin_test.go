package daemon

import (
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// LiteSpeed logs each match twice: its own "triggered!" line first, then the
// Apache-format line with the action, message, host and client. Once the log
// has shown the Apache format, the native twin adds no finding and does not
// count toward escalation a second time.
func TestLiteSpeedNativeTwinCountsOnce(t *testing.T) {
	resetModSecState()
	defer resetModSecState()
	installModSecRegistryForTest(t, map[int]string{900008: "deny"})
	cfg := &config.Config{}

	// An earlier event from another client shows the log carries both formats.
	parseModSecLogLineDeduped(`[Tue Dec 01 09:59:00.100000 2026] [error] [client 198.51.100.20] ModSecurity: Access denied with code 403, [Rule: 'REQUEST_URI' '@rx x'] [id "900008"] [msg "CSM VP: test"] [hostname "other.example.com"] [uri "/x"]`, cfg)

	natives := []string{
		`2026-12-01 10:00:00.100000 [NOTICE] [1000] [T1] [203.0.113.90:51081-4#APVH_test.example.com] [MODSEC] mod_security rule [id "900008"] at [/etc/apache2/conf.d/modsec/modsec2.user.conf:10] triggered!`,
		`2026-12-01 10:00:01.100000 [NOTICE] [1000] [T2] [203.0.113.90:51082#APVH_test.example.com:443] [MODSEC] mod_security rule [id "900008"] at [/etc/apache2/conf.d/modsec/modsec2.user.conf:10] triggered!`,
		`2026-12-01 10:00:02.100000 [NOTICE] [1000] [T3] [203.0.113.90:51083-9#APVH_test.example.com] [MODSEC] mod_security rule [id "900008"] at [/etc/apache2/conf.d/modsec/modsec2.user.conf:10] triggered!`,
	}
	apache := `[Tue Dec 01 10:00:00.099000 2026] [error] [client 203.0.113.90] ModSecurity: Access denied with code 403, [Rule: 'REQUEST_URI' '@rx x'] [id "900008"] [msg "CSM VP: test"] [hostname "test.example.com"] [uri "/x"]`

	for i, native := range natives {
		var got []alert.Finding
		got = append(got, parseModSecLogLineDeduped(native, cfg)...)
		got = append(got, parseModSecLogLineDeduped(apache, cfg)...)
		escalated := false
		for _, f := range got {
			if f.SourceIP == "" || f.Domain == "" {
				t.Fatalf("event %d: unattributed finding %+v", i+1, f)
			}
			escalated = escalated || f.Check == "modsec_csm_block_escalation"
		}
		// The default escalation needs three blocks: the third event, not an earlier one.
		if escalated != (i == len(natives)-1) {
			t.Fatalf("event %d: escalated = %t; findings %+v", i+1, escalated, got)
		}
	}
}

// A host whose LiteSpeed writes only native lines keeps every one.
func TestLiteSpeedNativeLinesStandAloneWithoutApacheFormat(t *testing.T) {
	resetModSecState()
	defer resetModSecState()
	installModSecRegistryForTest(t, map[int]string{900008: "deny"})
	got := parseModSecLogLineDeduped(`2026-12-01 10:00:00.100000 [NOTICE] [1000] [T1] [203.0.113.91:51081-4#APVH_test.example.com] [MODSEC] mod_security rule [id "900008"] at [/etc/apache2/conf.d/modsec/modsec2.user.conf:10] triggered!`, &config.Config{})
	if len(got) != 1 || got[0].SourceIP != "203.0.113.91" || got[0].Check != "modsec_block_realtime" {
		t.Fatalf("findings = %+v, want the native block", got)
	}
}
