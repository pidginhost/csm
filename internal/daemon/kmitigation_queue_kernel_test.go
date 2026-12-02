//go:build linux && bpf && kernelintegration

package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgzerocopy"
)

// The daemon must publish both reader stages for the loaded program and
// retain their final measurements after detaching it.
func TestKernelMitigationPublishesQueueHealth(t *testing.T) {
	id := afalgzerocopy.Entry.ID
	prefix := "bpf.kmitigation." + id
	cfg := &config.Config{Mode: config.ModeObserve}
	d := &Daemon{cfg: cfg, stopCh: make(chan struct{})}
	d.startKernelMitigations(kmitigation.HostFacts{})
	defer func() {
		close(d.stopCh)
		d.wg.Wait()
		rows := d.registeredQueueStatuses(time.Now())
		if ring := rows[prefix+".kernel"]; !ring.DroppedLowerBound || ring.Depth != 0 {
			t.Errorf("final kernel queue = %+v", ring)
		}
		if output := rows[prefix+".output"]; output.Capacity == 0 || output.Depth != 0 {
			t.Errorf("final output queue = %+v", output)
		}
		st := mitigationStatus(t, id)
		if st.Mode != kmitigation.ModeOff || st.Reason != "monitor stopped" {
			t.Errorf("stopped mitigation = %+v", st)
		}
	}()
	if st := mitigationStatus(t, id); st.Mode != kmitigation.ModeDetect {
		t.Fatalf("running mitigation = %+v", st)
	}
	rows := d.registeredQueueStatuses(time.Now())
	if output := rows[prefix+".output"]; output.Capacity == 0 {
		t.Errorf("output queue = %+v", output)
	}
	if ring := rows[prefix+".kernel"]; ring.Capacity == 0 || ring.DepthUnit != "bytes" || ring.DepthUnavailable {
		t.Errorf("kernel queue = %+v", ring)
	}
}
