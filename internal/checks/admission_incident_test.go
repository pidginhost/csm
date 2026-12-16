package checks

import (
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func TestIncidentAttributionRefusedAtSubmission(t *testing.T) {
	a := withAdmission(t)
	a.executes, a.lease = true, time.Hour
	a.respondErr = attributionRefusal(admission.CauseTargetMismatch)
	err := respondDerived(ApplyBlockRequest{Entry: admission.EntryIncident, IP: "192.0.2.1", TTL: time.Hour}, nil)
	if !errors.Is(err, ErrBlockRefusedOnEvidence) || len(a.calls) != 1 || len(a.refused) != 0 {
		t.Fatalf("answer %v, submissions %d, additional refusals %d", err, len(a.calls), len(a.refused))
	}
}
