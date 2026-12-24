package alert

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/processctx"
)

// AuditSchemaVersion is the value emitted in every AuditEvent's "v"
// field. Frozen contract -- downstream JSONL / syslog parsers pin on
// it. Bump only on incompatible schema changes; additive fields stay
// at the same version.
const AuditSchemaVersion = 1

// AuditEvent is the wire-stable shape every audit-log sink emits. JSON
// keys match what downstream SIEMs expect; fields are added at the
// end so older parsers ignore unknown ones.
type AuditEvent struct {
	V         int                        `json:"v"`
	Timestamp time.Time                  `json:"ts"`
	FindingID string                     `json:"finding_id"`
	Severity  string                     `json:"severity"`
	Check     string                     `json:"check"`
	Message   string                     `json:"message"`
	Details   string                     `json:"details,omitempty"`
	Context   string                     `json:"context,omitempty"`
	FilePath  string                     `json:"file_path,omitempty"`
	Hostname  string                     `json:"hostname"`
	TenantID  string                     `json:"tenant_id,omitempty"`
	Domain    string                     `json:"domain,omitempty"`
	Mailbox   string                     `json:"mailbox,omitempty"`
	Process   *processctx.ProcessContext `json:"process,omitempty"`
	CIDRs     []string                   `json:"cidrs,omitempty"`
	// The fields below are what incident correlation reads beyond the ones
	// above to classify findings and identify the actors involved.
	SourceIP         string   `json:"source_ip,omitempty"`
	CPUser           string   `json:"cp_user,omitempty"`
	SprayTargets     []string `json:"spray_targets,omitempty"`
	MailLoginFailure bool     `json:"mail_login_failure,omitempty"`
	// Producer names the reader that saw the finding's input.
	Producer string `json:"producer,omitempty"`
	// AttackTechniques are the MITRE ATT&CK identifiers of the check.
	AttackTechniques []string `json:"attack_techniques,omitempty"`
}

// AuditSink is what every audit-log destination implements. Emit must
// be safe for concurrent calls; the alert dispatcher fans out to
// multiple sinks per finding.
type AuditSink interface {
	// Name identifies the sink for diagnostics (e.g. "jsonl", "syslog").
	Name() string

	// Emit ships one event. Should return promptly; sinks that need
	// long-haul I/O are expected to handle their own buffering.
	Emit(event AuditEvent) error

	// Close releases any held resources. Safe to call multiple times.
	Close() error
}

// NewAuditEvent builds a versioned audit event from a Finding. hostname
// comes from cfg.Hostname (or os.Hostname() fallback); the caller is
// responsible for picking a stable value across emits.
//
// The finding is redacted here because this is the one constructor both
// audit sinks build from. Redaction used to run only while rendering
// the email digest, so secrets a watcher had copied out of a raw log
// line -- cPanel session identifiers, password fields -- were written
// to audit.jsonl and shipped to syslog in the clear.
func NewAuditEvent(hostname string, f Finding) AuditEvent {
	// Remediation records hash the original finding, so redaction must not
	// change the ID used to join those records to this event.
	id := FindingID(f)
	f = SanitizeFinding(f)
	targets := slices.Clone(f.SprayTargets)
	for i, target := range targets {
		targets[i] = redactSensitive(target)
	}
	return AuditEvent{
		V:         AuditSchemaVersion,
		Timestamp: f.Timestamp.UTC(),
		FindingID: id,
		Severity:  f.Severity.String(),
		Check:     f.Check,
		Message:   f.Message,
		Details:   f.Details,
		Context:   f.Context,
		FilePath:  f.FilePath,
		Hostname:  hostname,
		TenantID:  f.TenantID,
		Domain:    f.Domain,
		Mailbox:   f.Mailbox,
		Process:   f.Process,
		CIDRs:     f.CIDRs,

		SourceIP:         f.SourceIP,
		CPUser:           f.CPUser,
		SprayTargets:     targets,
		MailLoginFailure: f.MailLoginFailure,
		Producer:         f.Observation.Producer,
		AttackTechniques: attackTechniques(f.Check),
	}
}

var (
	attackTechniquesMu     sync.RWMutex
	attackTechniquesLookup func(check string) []string
)

// SetAttackTechniques installs or clears the lookup that names a check's MITRE
// ATT&CK techniques, and returns the previous one. The checks package registers
// it at package initialization, like SetIPResponsePolicy.
func SetAttackTechniques(lookup func(check string) []string) func(check string) []string {
	attackTechniquesMu.Lock()
	defer attackTechniquesMu.Unlock()
	previous := attackTechniquesLookup
	attackTechniquesLookup = lookup
	return previous
}

func attackTechniques(check string) []string {
	attackTechniquesMu.RLock()
	lookup := attackTechniquesLookup
	attackTechniquesMu.RUnlock()
	if lookup == nil {
		return nil
	}
	return lookup(check)
}

// Finding rebuilds the finding a recorded row describes, with every field
// incident correlation reads. Its observation keeps only the producer: the
// reader's position is local to the host that recorded it.
func (e AuditEvent) Finding() (Finding, error) {
	if e.V != AuditSchemaVersion {
		return Finding{}, errors.New("unsupported audit row version")
	}
	var sev Severity
	switch e.Severity {
	case "WARNING":
		sev = Warning
	case "HIGH":
		sev = High
	case "CRITICAL":
		sev = Critical
	default:
		return Finding{}, errors.New("unknown audit row severity")
	}
	f := Finding{
		recordedID:       e.FindingID,
		Severity:         sev,
		Check:            e.Check,
		Message:          e.Message,
		Details:          e.Details,
		Context:          e.Context,
		FilePath:         e.FilePath,
		TenantID:         e.TenantID,
		Domain:           e.Domain,
		Mailbox:          e.Mailbox,
		Process:          e.Process,
		CPUser:           e.CPUser,
		SprayTargets:     slices.Clone(e.SprayTargets),
		MailLoginFailure: e.MailLoginFailure,
		Observation:      Observation{Producer: e.Producer},
		Timestamp:        e.Timestamp,
	}
	restoreAuditAddresses(&f, e)
	return f, nil
}

// restoreAuditAddresses copies back the addresses a row recorded from the
// finding a classified producer built.
func restoreAuditAddresses(f *Finding, e AuditEvent) {
	f.SourceIP = e.SourceIP
	f.CIDRs = slices.Clone(e.CIDRs)
}

// FindingID returns the original ID for findings rebuilt from audit rows.
// For a live finding it hashes the canonical fields to a stable
// 16-hex-char ID. Two emits of the same finding (same timestamp + the
// same other fields) produce the same ID, so downstream dedup works
// across re-runs.
//
// The hash inputs use a "|" separator so the byte-for-byte
// concatenation cannot collide via field-boundary ambiguity (e.g. a
// Check name that ends in the same chars another field starts with).
func FindingID(f Finding) string {
	if f.recordedID != "" {
		return f.recordedID
	}
	h := sha256.New()
	_, _ = h.Write([]byte(f.Timestamp.UTC().Format(time.RFC3339Nano)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(f.Check))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(f.Severity.String()))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(f.Message))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(f.FilePath))
	return hex.EncodeToString(h.Sum(nil))[:16]
}
