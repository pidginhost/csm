package admission

import "time"

// Preview flips name the block shapes a live owner previews while legacy
// still applies them. Each moves to execution in its own flip, so the
// comparison judges them one by one. The names are persisted in action
// log rows and never change.
const (
	FlipIncident7d     = "incident_7d"
	FlipLong           = "long"
	FlipMailLoginSpray = "mail_login_spray"
	FlipCentralDay     = "central_day"
)

// IncidentSecondLifetime is the second block on the incident escalation ladder.
const IncidentSecondLifetime = 7 * 24 * time.Hour

// A zero lifetime matches any positive lifetime for the scan spray.
// executes marks a shape whose flip moved to execution: a live owner runs
// it under any lease, and its name labels only previews stamped earlier.
var previewShapes = [...]struct {
	name     string
	entry    Entry
	lifetime time.Duration
	executes bool
}{
	{},
	{FlipIncident7d, EntryIncident, IncidentSecondLifetime, true},
	{FlipLong, EntryIncident, LongLifetime, false},
	{FlipMailLoginSpray, EntryScan, 0, false},
	{FlipCentralDay, EntryCentral, 24 * time.Hour, false},
}

// Incident and incident spray share both preview lifetimes.
func previewEntry(entry Entry) Entry {
	if entry == EntryIncidentSpray {
		return EntryIncident
	}
	return entry
}

func previewIndex(entry Entry, lifetime time.Duration) int {
	if lifetime > 0 {
		entry = previewEntry(entry)
		for i, shape := range previewShapes[1:] {
			if shape.entry == entry && (shape.lifetime == 0 || shape.lifetime == lifetime) {
				return i + 1
			}
		}
	}
	return 0
}

// Executes reports that the flip of this block shape moved to execution,
// so a lease shorter than the lifetime no longer leaves it to legacy.
func Executes(entry Entry, lifetime time.Duration) bool {
	return previewShapes[previewIndex(entry, lifetime)].executes
}

// StampedPreviewFlip classifies work already selected for preview. A
// later change to the lease cannot change that selection.
func StampedPreviewFlip(entry Entry, lifetime time.Duration) string {
	return previewShapes[previewIndex(entry, lifetime)].name
}

// PreviewFlipMatchesEntry checks the two persisted names on a summary.
func PreviewFlipMatchesEntry(flip, entry string) bool {
	if entry == EntryIncidentSpray.String() {
		entry = EntryIncident.String()
	}
	for _, shape := range previewShapes[1:] {
		if shape.name == flip && shape.entry.String() == entry {
			return true
		}
	}
	return false
}

// PreviewFlips lists every preview flip.
func PreviewFlips() []string {
	names := make([]string, 0, len(previewShapes)-1)
	for _, shape := range previewShapes[1:] {
		names = append(names, shape.name)
	}
	return names
}
