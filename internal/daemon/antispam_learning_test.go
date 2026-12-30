package daemon

import (
	"testing"

	"github.com/pidginhost/csm/internal/antispam/reconcile"
	"github.com/pidginhost/csm/internal/checkpolicy"
)

func TestAntispamReconcilerKeepsLearningState(t *testing.T) {
	r := antispamReconciler()
	if r.Learning == nil {
		t.Fatal("daemon reconciler has no memory of failed learning generations")
	}
	if other := antispamReconciler(); other.Learning == r.Learning {
		t.Fatal("independent reconcile loops share learning holds")
	}
}

// Findings with an unregistered check name have no correlation policy; the
// registry scanner cannot see the reconcile constants, so list them here.
func TestAntispamChecksRegistered(t *testing.T) {
	for _, name := range []string{
		reconcile.CheckPrecondition, reconcile.CheckApplyFailed, reconcile.CheckRspamdDown,
		reconcile.CheckRspamdRecovered, reconcile.CheckScanError, reconcile.CheckFeed,
		reconcile.CheckIPMap, reconcile.CheckControllerOpen, reconcile.CheckLearning, reconcile.CheckFileReplaced,
	} {
		if _, ok := checkpolicy.LookupCheck(name); !ok {
			t.Errorf("check %s is not registered", name)
		}
	}
}

// Without the hook, files the worker backed up and replaced go unreported.
func TestAntispamReconcilerWiresReplaced(t *testing.T) {
	if antispamReconciler().Replaced == nil {
		t.Fatal("daemon reconciler does not list replaced files")
	}
}

func TestAntispamReconcilerWiresLearning(t *testing.T) {
	r := antispamReconciler()
	if r.EnsureKeys == nil || r.LoadKeys == nil || r.CollectLearning == nil {
		t.Fatal("daemon reconciler cannot create keys or collect learning facts")
	}
}
