package firewall

import (
	"errors"
	"time"
)

var (
	ErrActionDryRun       = errors.New("firewall action suppressed by dry-run policy")
	ErrActionAuditPending = errors.New("firewall action verified; audit delivery pending")
	ErrActionMissing      = errors.New("firewall action not found")
	ErrActionUnknown      = errors.New("firewall action outcome requires recovery")
)

// ActionRequest is the identity and policy input for one firewall decision.
// ID identifies a request, not an individual attempt to contact the kernel.
type ActionRequest struct {
	ID          string        `json:"id"`
	Operation   string        `json:"operation"`
	Target      string        `json:"target"`
	Reason      string        `json:"reason"`
	Actor       string        `json:"actor"`
	ActorDetail string        `json:"actor_detail,omitempty"`
	Source      string        `json:"source"`
	FindingID   string        `json:"finding_id,omitempty"`
	IncidentID  string        `json:"incident_id,omitempty"`
	UndoOf      string        `json:"undo_of,omitempty"`
	Automatic   bool          `json:"automatic,omitempty"`
	TTL         time.Duration `json:"ttl,omitempty"`
	// LoginSpray marks an automatic mail spray block: its row is the first
	// eviction victim at the temporary cap.
	LoginSpray bool `json:"login_spray,omitempty"`

	op *journalOp
}
