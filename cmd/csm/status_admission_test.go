package main

import (
	"strings"
	"testing"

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
