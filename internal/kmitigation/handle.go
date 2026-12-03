package kmitigation

import (
	"context"
	"errors"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/pidginhost/csm/internal/queuehealth"
)

// Handle is one loaded and attached entry. Its owner starts Reader, and on
// shutdown calls Detach, stops the reader, then Close.
type Handle struct {
	Reader Reader
	coll   *ebpf.Collection
	links  []link.Link
}

// Reader delivers an entry's decoded events.
type Reader interface {
	Start(context.Context) func()
	Events() <-chan queuehealth.Work[Event]
	Errors() <-chan error
	EventCount() uint64
	QueueStatuses(time.Time) map[string]queuehealth.Status
}

// NewHandle wraps programs a monitor loaded and attached itself, so the
// shared backend can run and tear them down like a catalog entry.
func NewHandle(coll *ebpf.Collection, links []link.Link, r Reader) *Handle {
	return &Handle{Reader: r, coll: coll, links: links}
}

// Detach removes the entry's programs from their hooks.
func (h *Handle) Detach() error {
	var errs []error
	for _, l := range h.links {
		errs = append(errs, l.Close())
	}
	h.links = nil
	return errors.Join(errs...)
}

// Close releases the loaded programs and maps.
func (h *Handle) Close() { h.coll.Close() }
