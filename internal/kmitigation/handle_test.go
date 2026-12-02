package kmitigation

import (
	"context"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"

	"github.com/pidginhost/csm/internal/queuehealth"
)

type countingLink struct {
	link.Link
	closed *int
}

func (l countingLink) Close() error {
	*l.closed++
	return nil
}

type idleReader struct{}

func (idleReader) Start(context.Context) func()                          { return func() {} }
func (idleReader) Events() <-chan queuehealth.Work[Event]                { return nil }
func (idleReader) Errors() <-chan error                                  { return nil }
func (idleReader) EventCount() uint64                                    { return 0 }
func (idleReader) QueueStatuses(time.Time) map[string]queuehealth.Status { return nil }

// A monitor that loads its own programs hands them over through NewHandle,
// so the shared backend detaches each link exactly once on shutdown.
func TestNewHandleOwnsLinks(t *testing.T) {
	var closed int
	r := idleReader{}
	h := NewHandle(nil, []link.Link{countingLink{closed: &closed}, countingLink{closed: &closed}}, r)
	if h.Reader != r {
		t.Fatalf("Reader = %v, want the one passed in", h.Reader)
	}
	if err := h.Detach(); err != nil || closed != 2 {
		t.Fatalf("Detach = %v, closed %d links, want 2", err, closed)
	}
	if err := h.Detach(); err != nil || closed != 2 {
		t.Fatalf("second Detach = %v, closed %d links, want still 2", err, closed)
	}
}
