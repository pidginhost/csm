//go:build linux && bpf

package bpf

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/pidginhost/csm/internal/queuehealth"
)

type queuedRingReader struct {
	records   []ringbuf.Record
	position  int
	exhausted chan struct{}
	closed    chan struct{}
	idleOnce  sync.Once
	closeOnce sync.Once
	flush     atomic.Bool
}

func (r *queuedRingReader) Read() (ringbuf.Record, error) {
	if r.position < len(r.records) {
		record := r.records[r.position]
		r.position++
		return record, nil
	}
	if r.flush.Swap(false) {
		return ringbuf.Record{}, ringbuf.ErrFlushed
	}
	r.idleOnce.Do(func() { close(r.exhausted) })
	<-r.closed
	return ringbuf.Record{}, ringbuf.ErrClosed
}

func (r *queuedRingReader) Flush() error {
	r.flush.Store(true)
	return nil
}

func (r *queuedRingReader) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

func TestReaderQueueHealthCountsConsumerAndDecoderLoss(t *testing.T) {
	rb := &queuedRingReader{exhausted: make(chan struct{}), closed: make(chan struct{})}
	for _, data := range [][]byte{{1}, {2}, {3}, {4}, nil, nil, nil} {
		rb.records = append(rb.records, ringbuf.Record{RawSample: data})
	}
	r := &Reader[int]{
		rb: rb, out: queuehealth.NewChannel[int](1, time.Minute), errs: make(chan error, 1),
		decode: func(data []byte) (int, error) {
			if len(data) == 0 {
				return 0, errors.New("invalid record")
			}
			return int(data[0]), nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-rb.exhausted:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not consume the scripted records")
	}
	if r.EventCount() != 1 || r.DroppedCount() != 3 {
		t.Fatalf("script did not fill the consumer queue: delivered=%d dropped=%d", r.EventCount(), r.DroppedCount())
	}
	provider, ok := any(r).(interface {
		QueueStatuses(time.Time) map[string]queuehealth.Status
	})
	if !ok {
		t.Fatal("BPF consumer and decoder loss have no health evidence")
	}
	got := provider.QueueStatuses(time.Now())["output"]
	if got.Depth != 1 || got.InFlight != 0 || got.Capacity != 1 || got.DroppedTotal != 6 || got.RecentDrops != 6 || got.Reason != "dropped_work" {
		t.Fatalf("BPF loss accounting concealed rejected records: %+v", got)
	}
}

func TestReaderStopCountsUnconsumedOutput(t *testing.T) {
	rb := &queuedRingReader{
		exhausted: make(chan struct{}), closed: make(chan struct{}),
		records: []ringbuf.Record{{RawSample: []byte{1}}, {RawSample: []byte{2}}, {RawSample: []byte{3}}},
	}
	r := &Reader[int]{rb: rb, out: queuehealth.NewChannel[int](3, time.Minute), decode: func(data []byte) (int, error) { return int(data[0]), nil }}
	stop := r.Start(context.Background())
	t.Cleanup(stop)
	select {
	case <-rb.exhausted:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not publish the scripted records")
	}
	stop()
	stop()
	got := r.QueueStatuses(time.Now())["output"]
	if got.Depth != 0 || got.InFlight != 0 || got.DroppedTotal != 3 || got.RecentDrops != 3 || got.Reason != "dropped_work" {
		t.Fatalf("stopped reader lost buffered output or counted it twice: %+v", got)
	}
	if _, ok := <-r.Events(); ok {
		t.Fatal("stop retained undeliverable output")
	}
}

func TestReaderQueueHealthRetainsBlockedConsumer(t *testing.T) {
	rb := &queuedRingReader{
		exhausted: make(chan struct{}), closed: make(chan struct{}),
		records: []ringbuf.Record{{RawSample: []byte{42}}},
	}
	r := &Reader[int]{rb: rb, out: queuehealth.NewChannel[int](1, time.Minute), decode: func(data []byte) (int, error) { return int(data[0]), nil }}
	stop := r.Start(context.Background())
	t.Cleanup(stop)
	var work queuehealth.Work[int]
	select {
	case work = <-r.Events():
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not publish its event")
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		work.Process(func(value int) {
			if value != 42 {
				t.Errorf("processor received %d, want 42", value)
			}
			close(entered)
			<-release
		})
	}()
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
		}
		<-done
	})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("event did not reach the consumer")
	}
	got := r.QueueStatuses(time.Now().Add(61 * time.Second))["output"]
	if got.Depth != 0 || got.InFlight != 1 || got.ProcessingSeconds < 61 || got.Reason != "processing_lag" {
		t.Fatalf("empty delivery queue hid a blocked consumer: %+v", got)
	}
	close(release)
	released = true
	<-done
	stop()
	if got := r.QueueStatuses(time.Now())["output"]; got.Depth != 0 || got.InFlight != 0 || got.DroppedTotal != 0 || got.Status != "ok" {
		t.Fatalf("completed delivery did not recover: %+v", got)
	}
}

func TestReaderKeepsKernelAndDecodedLossSeparate(t *testing.T) {
	rb := &queuedRingReader{
		exhausted: make(chan struct{}), closed: make(chan struct{}),
		records: []ringbuf.Record{{RawSample: []byte{1}}, {}, {RawSample: []byte{3}}},
	}
	ring := &measuredRing{}
	q := newKernelQueue(ring, func() (kernelCounts, error) {
		return kernelCounts{Lost: 4, Submitted: 5}, nil
	})
	r := &Reader[int]{
		rb: rb, kernel: q, out: queuehealth.NewChannel[int](3, time.Minute),
		decode: func(data []byte) (int, error) {
			if len(data) == 0 {
				return 0, errors.New("invalid record")
			}
			return int(data[0]), nil
		},
	}
	stop := r.Start(context.Background())
	t.Cleanup(stop)
	select {
	case <-rb.exhausted:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not finish scripted input")
	}
	stop()
	states := r.QueueStatuses(time.Now())
	kernel, exists := states["kernel"]
	output := states["output"]
	if !exists || kernel.DroppedTotal != 6 || kernel.Depth != 0 || kernel.DepthUnavailable || kernel.Reason != "dropped_work" {
		t.Fatalf("kernel losses must be four refused and two unread, not include the decoded rejection: %+v", states)
	}
	if output.DroppedTotal != 3 || output.Depth != 0 || output.InFlight != 0 || r.EventCount() != 2 {
		t.Fatalf("userspace losses must be one invalid and two abandoned records: states=%+v delivered=%d", states, r.EventCount())
	}
}

// An owner that can recover an event the full queue refused gets it on the
// reader goroutine; the queue still counts the drop.
func TestReaderHandsDroppedEventsToOwner(t *testing.T) {
	rb := &queuedRingReader{exhausted: make(chan struct{}), closed: make(chan struct{})}
	for _, data := range [][]byte{{1}, {2}, {3}} {
		rb.records = append(rb.records, ringbuf.Record{RawSample: data})
	}
	r := &Reader[int]{
		rb: rb, out: queuehealth.NewChannel[int](1, time.Minute), errs: make(chan error, 1),
		decode: func(data []byte) (int, error) { return int(data[0]), nil },
	}
	var dropped []int
	r.OnDrop(func(v int) { dropped = append(dropped, v) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-rb.exhausted:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not consume the scripted records")
	}
	if len(dropped) != 2 || dropped[0] != 2 || dropped[1] != 3 {
		t.Fatalf("owner received %v, want the two refused events", dropped)
	}
	if got := r.QueueStatuses(time.Now())["output"]; got.DroppedTotal != 2 || r.DroppedCount() != 2 {
		t.Fatalf("recovered drops left queue health: %+v, dropped=%d", got, r.DroppedCount())
	}
}

func TestReaderCaughtUp(t *testing.T) {
	rb := &queuedRingReader{exhausted: make(chan struct{}), closed: make(chan struct{})}
	rb.records = []ringbuf.Record{{RawSample: []byte{1}}, {RawSample: []byte{2}}, {}}
	counts, countErr := kernelCounts{Submitted: 3}, error(nil)
	r := &Reader[int]{
		rb: rb, out: queuehealth.NewChannel[int](1, time.Minute),
		kernel: &kernelQueue{counters: func() (kernelCounts, error) { return counts, countErr }},
		decode: func(data []byte) (int, error) {
			if len(data) == 0 {
				return 0, errors.New("invalid record")
			}
			return int(data[0]), nil
		},
	}
	caughtUp := r.CaughtUp()
	if caughtUp() {
		t.Fatal("caught up before the reader started")
	}
	done := make(chan struct{})
	go func() { defer close(done); r.Run(context.Background()) }()
	t.Cleanup(func() { _ = rb.Close(); <-done })
	select {
	case <-rb.exhausted:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not consume the scripted records")
	}
	// One event is in the queue, one was dropped and one did not decode.
	if !caughtUp() || len(r.Events()) != 1 {
		t.Fatalf("not caught up with all records handled, %d queued", len(r.Events()))
	}
	counts.Submitted++
	if !caughtUp() {
		t.Fatal("a later record counts as well")
	}
	if r.CaughtUp()() {
		t.Fatal("a record still in the ring does not count")
	}
	countErr = errors.New("no counter")
	if !r.CaughtUp()() {
		t.Fatal("an unreadable counter must not stop the caller")
	}
}

// Two producers can reserve in one order and submit in the other. The
// second record is already submitted when the refresh starts. Consuming
// the first one reaches that count without delivering the second one.
func TestReaderCaughtUpWithEarlierReservation(t *testing.T) {
	rb := &queuedRingReader{
		records:   []ringbuf.Record{{RawSample: []byte{1}, Remaining: 16}, {RawSample: []byte{2}}},
		exhausted: make(chan struct{}), closed: make(chan struct{}),
	}
	decoding, release := make(chan struct{}), make(chan struct{})
	submitted := uint64(1)
	q := newKernelQueue(&measuredRing{bytes: 32}, func() (kernelCounts, error) {
		return kernelCounts{Submitted: submitted}, nil
	})
	r := &Reader[int]{
		rb: rb, kernel: q, out: queuehealth.NewChannel[int](2, time.Minute), errs: make(chan error, 1),
		decode: func(data []byte) (int, error) {
			if data[0] == 2 {
				close(decoding)
				<-release
			}
			return int(data[0]), nil
		},
	}
	caughtUp := r.CaughtUp()
	submitted++
	stop := r.Start(context.Background())
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() { unblock(); stop() })
	select {
	case <-decoding:
	case <-time.After(5 * time.Second):
		t.Fatal("reader never reached the second record")
	}
	next := r.CaughtUp()
	if caughtUp() || next() || len(r.Events()) != 1 {
		t.Fatal("an earlier reservation counted for a record still in the decoder")
	}
	unblock()
	select {
	case <-rb.exhausted:
	case <-time.After(5 * time.Second):
		t.Fatal("reader never drained the ring")
	}
	if !caughtUp() || !next() || len(r.Events()) != 2 || len(r.Errors()) != 0 {
		t.Fatal("reader did not deliver both records cleanly")
	}
	stop()
	states := r.QueueStatuses(time.Now())
	if states["kernel"].DroppedTotal != 0 || states["output"].DroppedTotal != 2 {
		t.Fatalf("abandoned output was not counted exactly once: %+v", states)
	}
}

func TestReaderCaughtUpAfterShutdown(t *testing.T) {
	rb := &queuedRingReader{exhausted: make(chan struct{}), closed: make(chan struct{})}
	released := false
	q := newKernelQueue(&measuredRing{}, func() (kernelCounts, error) {
		if released {
			t.Fatal("read counters after the map was released")
		}
		return kernelCounts{Submitted: 1}, nil
	})
	r := &Reader[int]{rb: rb, kernel: q, out: queuehealth.NewChannel[int](1, time.Minute)}
	caughtUp := r.CaughtUp()
	stop := r.Start(context.Background())
	stop()
	released = true
	if !r.CaughtUp()() || !caughtUp() {
		t.Fatal("waiting for a record already counted as abandoned at shutdown")
	}
	if got := r.QueueStatuses(time.Now())["kernel"].DroppedTotal; got != 1 {
		t.Fatalf("unread kernel records = %d, want 1", got)
	}
}
