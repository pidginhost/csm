package daemon

import (
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// The owner counts nothing itself: the daemon must hand it the counters the
// status page and the challenge panel read.
func TestAdmissionOwnerCountsBlocksThroughTheDaemon(t *testing.T) {
	observe := (&Daemon{cfg: &config.Config{}}).admissionOptions(nil).ObserveBlock
	if observe == nil {
		t.Fatal("the daemon gives the owner no block counter")
	}
	before := checks.ChallengeEscalatedCount(firewall.BlockOutcomeLive)
	observe(admission.EntryChallengeTimeout, firewall.BlockOutcomeLive, nil)
	if got := checks.ChallengeEscalatedCount(firewall.BlockOutcomeLive); got != before+1 {
		t.Fatalf("live challenge escalations = %d, want %d", got, before+1)
	}
}
