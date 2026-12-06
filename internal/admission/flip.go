package admission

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

// PreviewFlips lists every preview flip.
func PreviewFlips() []string {
	return []string{FlipIncident7d, FlipLong, FlipMailLoginSpray, FlipCentralDay}
}
