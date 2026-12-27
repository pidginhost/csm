package main

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/health"
)

// Human status says whether admission runs automatic blocks, which paths
// it runs and which it still only previews while legacy blocking applies
// them. A daemon without an admission owner prints no admission line.
func TestStatusDisplaysAdmissionPaths(t *testing.T) {
	executing := &health.AdmissionOwner{Executing: true, BlockEntries: []string{"scan", "incident"},
		PreviewFlips: []string{"incident_7d", "long"}, PreviewEntries: []string{"netblock", "mail_subnet"}}
	for _, tc := range []struct {
		name      string
		admission *health.AdmissionStatus
		want      []string
		absent    []string
	}{
		{"no owner", nil, nil, []string{"admission"}},
		{"owner without a view", &health.AdmissionStatus{}, nil, []string{"admission"}},
		{"stopped", &health.AdmissionStatus{Owner: &health.AdmissionOwner{Executing: true, Error: "ledger closed"}},
			[]string{"admission:        not running; csm doctor names the cause"}, []string{"runs", "admission preview:"}},
		{"previewing", &health.AdmissionStatus{Owner: &health.AdmissionOwner{}},
			[]string{"admission:        previews only; existing blocking is unaffected"}, []string{"runs", "admission preview:"}},
		{"executing", &health.AdmissionStatus{Owner: executing},
			[]string{"admission:        runs scan, incident\n", "admission preview: incident_7d, long, netblock, mail_subnet (legacy blocking applies these)"}, []string{"held"}},
		{"executing without paths", &health.AdmissionStatus{Owner: &health.AdmissionOwner{Executing: true}},
			[]string{"admission:        runs none\n"}, []string{"admission preview:"}},
		{"held", &health.AdmissionStatus{Owner: &health.AdmissionOwner{Executing: true, BlockEntries: []string{"scan"}, ExecutionHeld: "firewall apply failed"}},
			[]string{"admission:        runs scan; blocks held, csm doctor names the cause"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := &health.Snapshot{Admission: tc.admission}
			out := captureStdout(t, func() { printStatusHuman(control.StatusResult{Snapshot: snap}) })
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("status lacks %q:\n%s", w, out)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(out, a) {
					t.Errorf("status carries %q:\n%s", a, out)
				}
			}
		})
	}
}

func TestStatusAdmissionOutagesAndForecasts(t *testing.T) {
	forecastError := "snapshot"
	for _, tc := range []struct {
		name    string
		owner   health.AdmissionOwner
		ingress *admission.IngressHealth
		want    string
	}{
		{"forecast", health.AdmissionOwner{DryRun: &health.AdmissionDryRun{Active: true}, BlockEntries: []string{"scan"}}, nil,
			"dry run; forecasts only"},
		{"forecast failed", health.AdmissionOwner{DryRun: &health.AdmissionDryRun{Active: true, ForecastError: &forecastError}}, nil,
			"dry run; forecast held, csm doctor names the cause"},
		{"policy refused during dry run", health.AdmissionOwner{ExecutionHeld: "policy refused", DryRun: &health.AdmissionDryRun{ForecastError: &forecastError}}, nil,
			"execution held, csm doctor names the cause"},
		{"clock failed", health.AdmissionOwner{Executing: true, TickError: "clock refused", BlockEntries: []string{"scan"}}, nil,
			"configured for scan; clock failed, csm doctor names the cause"},
		{"clock degraded", health.AdmissionOwner{Executing: true, ClockDegraded: true, BlockEntries: []string{"scan"}}, nil,
			"configured for scan; clock degraded, csm doctor names the cause"},
		{"clock behind", health.AdmissionOwner{Executing: true, ClockDegraded: true, ClockWaitSeconds: 5400, BlockEntries: []string{"scan"}}, nil,
			"configured for scan; clock degraded, blocks wait 1h30m0s, csm doctor names the cause"},
		{"clock held", health.AdmissionOwner{Executing: true, ClockHeld: true, ClockWaitSeconds: 280, Error: "far ahead", TickError: "far ahead", BlockEntries: []string{"scan"}}, nil,
			"configured for scan; waiting up to 4m40s for the clock, csm doctor names the cause"},
		{"turn failed", health.AdmissionOwner{Executing: true, TurnError: "turn failed", BlockEntries: []string{"incident"}}, nil,
			"configured for incident; last turn failed, csm doctor names the cause"},
		{"ingress stopped", health.AdmissionOwner{Executing: true, BlockEntries: []string{"scan"}}, &admission.IngressHealth{},
			"configured for scan; refusing new responses, csm doctor names the cause"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := &health.Snapshot{Capabilities: []string{"status.admission.preview_entries.v1"},
				Admission: &health.AdmissionStatus{Owner: &tc.owner, Ingress: tc.ingress}}
			out := captureStdout(t, func() { printStatusHuman(control.StatusResult{Snapshot: snap}) })
			if !strings.Contains(out, "admission:        "+tc.want+"\n") || strings.Contains(out, "admission preview:") {
				t.Errorf("expected %q without live previews, got:\n%s", tc.want, out)
			}
		})
	}
}

func TestStatusAdmissionRangeReporting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		caps   []string
		ranges []string
		want   string
	}{
		{"older daemon", []string{"status.admission.v1"}, nil, "admission ranges: range previews not reported by this daemon"},
		{"no ranges enabled", []string{"status.admission.preview_entries.v1"}, nil, ""},
		{"ranges only", []string{"status.admission.preview_entries.v1"}, []string{"asn_crawl"}, "admission preview: asn_crawl (legacy blocking applies these)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &health.AdmissionOwner{Executing: true, BlockEntries: []string{"scan"}, PreviewEntries: tc.ranges}
			snap := &health.Snapshot{Capabilities: tc.caps, Admission: &health.AdmissionStatus{Owner: owner}}
			out := captureStdout(t, func() { printAdmissionStatusHuman(snap) })
			want := "admission:        runs scan\n"
			if tc.want != "" {
				want += tc.want + "\n"
			}
			if out != want {
				t.Errorf("got %q, want %q", out, want)
			}
		})
	}
}
