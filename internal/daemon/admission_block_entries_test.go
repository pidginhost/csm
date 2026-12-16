package daemon

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/config"
)

// The entries whose automatic IP blocks admission may run follow the
// switches their legacy paths test. A central block lasts a day, so under
// a shorter block lease it stays on the legacy path and is not listed.
func TestAdmissionBlockEntriesFollowTheConfig(t *testing.T) {
	const on = "auto_response:\n  enabled: true\n  block_ips: true\n"
	central := "reputation:\n  central:\n    enabled: true\n    action: block_if_local_corroborated\n"
	scan := admission.EntryScan
	for _, tc := range []struct {
		name, yaml string
		want       []admission.Entry
	}{
		{"auto response off", "auto_response:\n  enabled: false\n  block_ips: true\n", nil},
		{"no ip blocks", "auto_response:\n  enabled: true\n", nil},
		{"scan", on, []admission.Entry{scan}},
		{"challenge", on + "challenge:\n  enabled: true\n", []admission.Entry{scan, admission.EntryChallengeTimeout}},
		{"incident", on + "incidents:\n  auto_block:\n    enabled: true\n    block_at_severity: high\n", []admission.Entry{scan, admission.EntryIncident}},
		{"incident detection only", on + "incidents:\n  auto_block:\n    enabled: true\n", []admission.Entry{scan}},
		{"spray", on + "incidents:\n  spray_suppression:\n    enabled: true\n    block_at_severity: critical\n", []admission.Entry{scan, admission.EntryIncidentSpray}},
		{"central", on + central, []admission.Entry{scan, admission.EntryCentral}},
		{"central under a short lease", on + "  block_expiry: 12h\n" + central, []admission.Entry{scan}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if got, _, _ := admissionBlockPaths(cfg, parseBlockExpiry(cfg.AutoResponse.BlockExpiry)); !slices.Equal(got, tc.want) {
				t.Fatalf("entries = %v, want %v", got, tc.want)
			}
		})
	}
}

// The policy names every entry admission can execute even when its switch
// is off, so admission takes and refuses that block rather than leaving it
// to legacy. The status list still follows the switches.
func TestExecutionPolicyExecutesSwitchedOffEntries(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	d := &Daemon{}
	publishTestConfig(t, "auto_response:\n  enabled: true\n  block_ips: true\n")
	p := d.executionPolicy()
	all := []admission.Entry{admission.EntryScan, admission.EntryChallengeTimeout, admission.EntryIncident, admission.EntryIncidentSpray, admission.EntryCentral}
	if !slices.Equal(p.ExecutableEntries, all) {
		t.Fatalf("executable entries = %v, want %v", p.ExecutableEntries, all)
	}
	if got, _, _ := p.BlockPaths(); !slices.Equal(got, []admission.Entry{admission.EntryScan}) {
		t.Fatalf("block entries = %v, want only the scan entry", got)
	}
}

// The preview flips are the block shapes the live config lets reach admission
// that the block lease leaves to legacy: incident rungs longer than the
// lease, a day-long central block under a shorter lease, and every
// enforce mode mail spray block.
func TestAdmissionPreviewFlipsFollowTheConfig(t *testing.T) {
	const on = "auto_response:\n  enabled: true\n  block_ips: true\n"
	const incidentBlock = "  auto_block:\n    enabled: true\n    block_at_severity: high\n"
	const incidents = "incidents:\n" + incidentBlock
	const spraySuppression = "incidents:\n  spray_suppression:\n    enabled: true\n    block_at_severity: critical\n"
	const central = "reputation:\n  central:\n    enabled: true\n    action: block_if_local_corroborated\n"
	const mailSpray = "thresholds:\n  mail_spray_mode: enforce\n"
	lease := func(d string) string { return "  block_expiry: " + d + "\n" }
	all := incidents + central + mailSpray
	for _, tc := range []struct {
		name, yaml string
		want       []string
	}{
		{"auto response off", "auto_response:\n  enabled: false\n  block_ips: true\n" + all, nil},
		{"default lease", on + all, []string{"incident_7d", "long", "mail_login_spray"}},
		{"12h lease", on + lease("12h") + all, []string{"central_day", "incident_7d", "long", "mail_login_spray"}},
		{"24h lease", on + lease("24h") + all, []string{"incident_7d", "long", "mail_login_spray"}},
		{"7d lease", on + lease("168h") + all, []string{"long", "mail_login_spray"}},
		{"30d lease", on + lease("720h") + all, []string{"mail_login_spray"}},
		{"incident switch off", on + lease("12h") + central + mailSpray, []string{"central_day", "mail_login_spray"}},
		{"incident spray ladder", on + spraySuppression, []string{"incident_7d", "long"}},
		{"both incident ladders", on + spraySuppression + incidentBlock, []string{"incident_7d", "long"}},
		{"mail spray shorter than lease", on + mailSpray + "  mail_spray_block_expiry: 1h\n", []string{"mail_login_spray"}},
		{"central off", on + lease("12h") + incidents, []string{"incident_7d", "long"}},
		{"mail spray observe", on + lease("12h") + incidents + central, []string{"central_day", "incident_7d", "long"}},
		{"mail spray off", on + incidents + "thresholds:\n  mail_spray_mode: off\n", []string{"incident_7d", "long"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if _, got, _ := admissionBlockPaths(cfg, parseBlockExpiry(cfg.AutoResponse.BlockExpiry)); !slices.Equal(got, tc.want) {
				t.Fatalf("flips = %v, want %v", got, tc.want)
			}
		})
	}
	if entries, got, previewed := admissionBlockPaths(nil, 0); entries != nil || got != nil || previewed != nil {
		t.Fatalf("no config names entries %v, flips %v, previewed entries %v", entries, got, previewed)
	}
}

// The execution policy reports the preview flips of the config live at each
// call.
func TestExecutionPolicyNamesPreviewFlips(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	d := &Daemon{}
	publishTestConfig(t, "auto_response:\n  enabled: true\n  block_ips: true\nthresholds:\n  mail_spray_mode: enforce\n")
	p := d.executionPolicy()
	if _, got, _ := p.BlockPaths(); !slices.Equal(got, []string{"mail_login_spray"}) {
		t.Fatalf("preview flips = %v, want mail_login_spray", got)
	}
	publishTestConfig(t, "auto_response:\n  enabled: true\n  block_ips: true\n")
	if _, got, _ := p.BlockPaths(); got != nil {
		t.Fatalf("preview flips after a reload = %v, want none", got)
	}
}

// A published lease can change before the owner installs its next policy.
// Routing still uses the installed lease, while response switches are live.
func TestStatusBlockPathsUseInstalledLease(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	const on = "auto_response:\n  enabled: true\n  block_ips: true\n"
	const central = "reputation:\n  central:\n    enabled: true\n    action: block_if_local_corroborated\n"
	d := &Daemon{}
	publishTestConfig(t, on+"  block_expiry: 24h\n")
	p := d.executionPolicy()
	publishTestConfig(t, on+"  block_expiry: 12h\n"+central)
	entries, flips, _ := p.BlockPaths()
	if !slices.Contains(entries, admission.EntryCentral) || len(flips) != 0 {
		t.Fatalf("installed day lease: entries %v, flips %v", entries, flips)
	}
	p = d.executionPolicy()
	entries, flips, _ = p.BlockPaths()
	if slices.Contains(entries, admission.EntryCentral) || !slices.Equal(flips, []string{admission.FlipCentralDay}) {
		t.Fatalf("new half-day lease: entries %v, flips %v", entries, flips)
	}
}

// Range entries admission does not run stay with legacy blocking, and a
// live owner previews them: mail spray subnets, ASN crawl ranges and, with
// netblock on, netblock ranges. Each follows the switches its legacy path
// tests. An explicit zero crawl minimum turns the crawl detector off, so no
// crawl range reaches admission.
func TestAdmissionPreviewEntriesFollowTheConfig(t *testing.T) {
	const on = "auto_response:\n  enabled: true\n  block_ips: true\n"
	const netblock = "  netblock: true\n"
	mail, crawl, nb := admission.EntryMailSubnet, admission.EntryASNCrawl, admission.EntryNetblock
	for _, tc := range []struct {
		name, yaml string
		want       []admission.Entry
	}{
		{"auto response off", "auto_response:\n  enabled: false\n  block_ips: true\n" + netblock, nil},
		{"no ip blocks", "auto_response:\n  enabled: true\n" + netblock, nil},
		{"netblock off", on, []admission.Entry{crawl, mail}},
		{"netblock on", on + netblock, []admission.Entry{nb, crawl, mail}},
		{"crawl detector off", on + netblock + "thresholds:\n  http_asn_crawl_min_ips: 0\n", []admission.Entry{nb, mail}},
		{"crawl disabled", on + "disabled_checks: [http_asn_crawl]\n", []admission.Entry{mail}},
		{"runner disabled", on + "disabled_checks: [wp_bruteforce]\n", []admission.Entry{mail}},
		{"shared runner disabled", on + netblock + "disabled_checks: [http_scanner_profile]\n", []admission.Entry{nb, mail}},
		{"email muted", on + "alerts:\n  email:\n    disabled_checks: [http_asn_crawl]\n", []admission.Entry{crawl, mail}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, got := admissionBlockPaths(cfg, parseBlockExpiry(cfg.AutoResponse.BlockExpiry)); !slices.Equal(got, tc.want) {
				t.Fatalf("previewed entries = %v, want %v", got, tc.want)
			}
		})
	}
}

// A range entry admission runs is a block entry, never a previewed one.
func TestExecutableRangeEntryIsNotPreviewed(t *testing.T) {
	prev := admissionExecutableEntries
	admissionExecutableEntries = append(slices.Clone(prev), admission.EntryASNCrawl)
	t.Cleanup(func() { admissionExecutableEntries = prev })
	cfg, err := config.LoadBytes([]byte("auto_response:\n  enabled: true\n  block_ips: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	entries, _, previewed := admissionBlockPaths(cfg, parseBlockExpiry(cfg.AutoResponse.BlockExpiry))
	if !slices.Equal(entries, []admission.Entry{admission.EntryScan, admission.EntryASNCrawl}) {
		t.Fatalf("block entries = %v, want scan and asn_crawl", entries)
	}
	if !slices.Equal(previewed, []admission.Entry{admission.EntryMailSubnet}) {
		t.Fatalf("previewed entries = %v, want only mail_subnet", previewed)
	}
	cfg.Thresholds.HTTPASNCrawlMinIPs = 0
	entries, _, previewed = admissionBlockPaths(cfg, parseBlockExpiry(cfg.AutoResponse.BlockExpiry))
	if !slices.Equal(entries, []admission.Entry{admission.EntryScan}) || !slices.Equal(previewed, []admission.Entry{admission.EntryMailSubnet}) {
		t.Fatalf("disabled crawl should appear in neither list, got block %v, preview %v", entries, previewed)
	}
}
