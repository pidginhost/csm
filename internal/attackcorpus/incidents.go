package attackcorpus

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/incident"
)

// SeenIncident is an incident a path's findings formed, as a report shows it.
type SeenIncident struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
}

// stampFallback dates a run whose findings carry no time at all.
var stampFallback = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// shippedCfg is the shipped config, which the replay correlates under.
var shippedCfg = sync.OnceValues(func() (*config.Config, error) { return Config("") })

// replayIncidents records findings as the audit log would and replays them
// through the incident correlator under the shipped config. Findings at one
// instant are one batch, deduplicated as the daemon does before correlating.
// An unstamped finding is placed at the latest stamped instant.
func replayIncidents(findings []Observed, home string) ([]SeenIncident, error) {
	cfg, err := shippedCfg()
	if err != nil {
		return nil, err
	}
	var latest time.Time
	for _, o := range findings {
		if at := o.Finding.Timestamp; !at.IsZero() && (latest.IsZero() || at.After(latest)) {
			latest = at
		}
	}
	if latest.IsZero() {
		latest = stampFallback
	}
	batches := make(map[time.Time][]alert.Finding)
	for _, o := range findings {
		f := o.Finding
		if f.Timestamp.IsZero() {
			f.Timestamp = latest
		}
		if home != "" {
			// A scan driver can attribute a path from the message when
			// the finding has no structured path.
			if f.FilePath == "" && o.File != "@crontab" && filepath.IsLocal(o.File) {
				f.FilePath = filepath.Join(home, o.File)
			}
			if rel, pathErr := filepath.Rel(home, f.FilePath); pathErr == nil && filepath.IsLocal(rel) {
				f.FilePath = filepath.Join("/home", filepath.Base(home), rel)
			}
		}
		at := f.Timestamp.UTC()
		batches[at] = append(batches[at], f)
	}
	var rows []alert.AuditEvent
	// Replay orders the distinct instants. Each batch retains dispatch order.
	for _, batch := range batches {
		for _, f := range alert.Deduplicate(batch) {
			rows = append(rows, alert.NewAuditEvent("", f))
		}
	}
	incidents, err := incident.Replay(cfg, rows)
	if err != nil {
		return nil, err
	}
	var out []SeenIncident
	for _, inc := range incidents {
		out = append(out, SeenIncident{Kind: string(inc.Kind), Severity: inc.Severity.String()})
	}
	slices.SortFunc(out, func(a, b SeenIncident) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Severity, b.Severity))
	})
	return out, nil
}

// incidentFailures holds the incidents to the path's expectation. A control
// forms none, an incident gap closes on any incident, and an expected
// incident must form at its severity. Other incidents are reported only.
func incidentFailures(s Sample, e PathExpect, incidents []SeenIncident) []string {
	var out []string
	kinds := func() []string {
		var k []string
		for _, inc := range incidents {
			if !slices.Contains(k, inc.Kind) {
				k = append(k, inc.Kind)
			}
		}
		return k
	}
	switch {
	case s.Kind == "control":
		for _, k := range kinds() {
			out = append(out, "false positive: incident "+k)
		}
	case e.IncidentGap != "":
		for _, k := range kinds() {
			out = append(out, "gap closed: incident "+k+" formed")
		}
	case e.Incident != nil:
		floor, _ := severityLevel(e.Incident.MinSeverity)
		best := alert.Severity(-1)
		for _, inc := range incidents {
			if sev, ok := severityLevel(inc.Severity); ok && inc.Kind == e.Incident.Kind && sev > best {
				best = sev
			}
		}
		switch {
		case best < 0:
			out = append(out, "missed: incident "+e.Incident.Kind)
		case best < floor:
			out = append(out, fmt.Sprintf("severity: incident %s is %s, want %s or above", e.Incident.Kind, best, floor))
		}
	}
	return out
}
