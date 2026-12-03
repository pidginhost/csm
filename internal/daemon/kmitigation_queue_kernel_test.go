//go:build linux && bpf && kernelintegration

package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgzerocopy"
)

// The daemon must publish both reader stages for each loaded program and
// retain their final measurements after detaching it.
func TestKernelMitigationPublishesQueueHealth(t *testing.T) {
	ids := []string{afalgzerocopy.Entry.ID, kmitigation.UnexplainedRoot.ID}
	// The runner's private PID namespace would refuse the unexplained-root
	// monitor.
	unexplainedRootHostPIDNS = false
	defer func() { unexplainedRootHostPIDNS = true }()
	cfg := &config.Config{Mode: config.ModeObserve}
	d := &Daemon{cfg: cfg, stopCh: make(chan struct{})}
	d.startKernelMitigations(kmitigation.HostFacts{})
	defer func() {
		close(d.stopCh)
		d.wg.Wait()
		rows := d.registeredQueueStatuses(time.Now())
		for _, id := range ids {
			prefix := "bpf.kmitigation." + id
			if ring := rows[prefix+".kernel"]; !ring.DroppedLowerBound || ring.Depth != 0 {
				t.Errorf("%s: final kernel queue = %+v", id, ring)
			}
			if output := rows[prefix+".output"]; output.Capacity == 0 || output.Depth != 0 {
				t.Errorf("%s: final output queue = %+v", id, output)
			}
			st := mitigationStatus(t, id)
			if st.Mode != kmitigation.ModeOff || st.Reason != "monitor stopped" {
				t.Errorf("stopped mitigation = %+v", st)
			}
		}
	}()
	rows := d.registeredQueueStatuses(time.Now())
	for _, id := range ids {
		if st := mitigationStatus(t, id); st.Mode != kmitigation.ModeDetect || st.Reason != "" {
			t.Fatalf("running mitigation = %+v", st)
		}
		prefix := "bpf.kmitigation." + id
		if output := rows[prefix+".output"]; output.Capacity == 0 {
			t.Errorf("%s: output queue = %+v", id, output)
		}
		if ring := rows[prefix+".kernel"]; ring.Capacity == 0 || ring.DepthUnit != "bytes" || ring.DepthUnavailable {
			t.Errorf("%s: kernel queue = %+v", id, ring)
		}
	}
}
