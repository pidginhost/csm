//go:build linux && bpf

package bpf

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/queuehealth"
)

// ringReader is the subset of *ringbuf.Reader that Reader depends on. It exists
// so the close/shutdown logic can be exercised without a privileged BPF map.
type ringReader interface {
	Read() (ringbuf.Record, error)
	Flush() error
	Close() error
}

// Reader wraps cilium/ebpf's ringbuf.Reader with a per-feature decoder
// callback and a tracked Go channel. Each BPF feature defines its own event
// struct (CSMConnEvent, CSMExecEvent, etc.) plus a decode func, then loops
// over Events() in its Run goroutine, processing each work item through Process.
//
// The decoder runs on the reader goroutine; keep it allocation-light. Slow
// userspace work (allocating findings, IO) belongs in the consumer.
type Reader[T any] struct {
	rb        ringReader
	decode    func([]byte) (T, error)
	out       *queuehealth.Channel[T]
	kernel    *kernelQueue
	consumed  atomic.Uint64
	errs      chan error
	count     atomic.Uint64
	dropped   atomic.Uint64
	onDrop    func(T)
	closeOnce sync.Once
	closeErr  error

	// Protected by kernel.mu. Flush notifications can coalesce, so
	// only one request may be in the poller at a time.
	requested, flushed uint64
}

// NewReader takes an event ring, its loss/submission counter map and a decoder.
// The caller keeps both maps alive until the reader and consumer stop.
func NewReader[T any](m, counters *ebpf.Map, decode func([]byte) (T, error)) (*Reader[T], error) {
	if m == nil {
		return nil, errors.New("nil ringbuf map")
	}
	if counters == nil {
		return nil, errors.New("nil kernel queue counter map")
	}
	if decode == nil {
		return nil, errors.New("nil decoder")
	}
	rb, err := ringbuf.NewReader(m)
	if err != nil {
		return nil, fmt.Errorf("ringbuf.NewReader: %w", err)
	}
	return &Reader[T]{
		rb: rb,
		kernel: newKernelQueue(rb, func() (kernelCounts, error) {
			var counts kernelCounts
			err := counters.Lookup(uint32(0), &counts)
			return counts, err
		}),
		decode: decode,
		out:    queuehealth.NewChannel[T](256, time.Minute),
		errs:   make(chan error, 1),
	}, nil
}

// Events returns the channel that delivers decoded events. Closed when Run
// returns (either ctx.Done() or rb.Close()).
func (r *Reader[T]) Events() <-chan queuehealth.Work[T] { return r.out.Items() }

// QueueStatuses includes decoder failures and abandoned output, in addition
// to the full-consumer-queue losses counted by DroppedCount.
func (r *Reader[T]) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	states := map[string]queuehealth.Status{"output": r.out.Snapshot(now)}
	if r.kernel != nil {
		states["kernel"] = r.kernel.snapshot(time.Now, r.consumed.Load)
	}
	return states
}

// Start returns a stop function that joins the producer before discarding
// unconsumed output. The owner stops consuming and detaches kernel producers
// before calling it, and keeps the BPF maps alive until it returns.
// Call once, instead of Run, for a reader owned by a backend consumer.
func (r *Reader[T]) Start(ctx context.Context) func() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()
	return func() {
		_ = r.Close()
		<-done
		r.out.DiscardPending()
		if r.kernel != nil {
			r.kernel.finish(time.Now, r.consumed.Load())
		}
	}
}

// OnDrop passes each decoded event the full output queue refuses to fn, on
// the reader goroutine, so the owner can recover it. The queue still counts
// the drop. Call before Start; fn must not block.
func (r *Reader[T]) OnDrop(fn func(T)) { r.onDrop = fn }

// Errors reports one unexpected read error per outage. Run keeps retrying;
// a successful read resets the outage gate so a later failure is reported.
func (r *Reader[T]) Errors() <-chan error { return r.errs }

// EventCount returns the total number of decoded events emitted on the channel.
func (r *Reader[T]) EventCount() uint64 { return r.count.Load() }

// DroppedCount returns events that decoded successfully but were dropped
// because the consumer did not keep up with Events().
func (r *Reader[T]) DroppedCount() uint64 { return r.dropped.Load() }

// Run blocks until ctx is cancelled or the underlying reader is closed.
// Decoder errors are logged at warn level (do not stall the loop on a single
// malformed record).
func (r *Reader[T]) Run(ctx context.Context) {
	defer r.out.Close()
	if r.errs != nil {
		defer close(r.errs)
	}
	// Closing the reader is what unblocks the Read() below on shutdown. Both
	// this ctx watcher and an external Close() funnel through closeReader, which
	// runs exactly once, so the underlying ringbuf reader is never closed twice
	// (which would race cilium's reader teardown). The watcher exits when Run
	// returns -- via done -- so an external Close() does not leak it.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = r.closeReader()
		case <-done:
		}
	}()
	retryDelay := 10 * time.Millisecond
	errorReported := false
	for {
		rec, err := r.rb.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			if errors.Is(err, ringbuf.ErrFlushed) {
				r.finishFlush()
				continue
			}
			csmlog.Warn("bpf ringbuf read error", "err", err)
			if !errorReported && r.errs != nil {
				select {
				case r.errs <- err:
				default:
				}
				errorReported = true
			}
			timer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if retryDelay < 5*time.Second {
				retryDelay *= 2
				if retryDelay > 5*time.Second {
					retryDelay = 5 * time.Second
				}
			}
			continue
		}
		retryDelay = 10 * time.Millisecond
		errorReported = false
		ev, err := r.decode(rec.RawSample)
		if err != nil {
			csmlog.Warn("bpf ringbuf decode error", "err", err, "len", len(rec.RawSample))
			r.out.Lose(1)
			r.consumed.Add(1)
			continue
		}
		if r.out.TrySend(ev) {
			r.count.Add(1)
		} else {
			dropped := r.dropped.Add(1)
			if shouldLogDroppedEvent(dropped) {
				csmlog.Warn("bpf ringbuf consumer back-pressure dropped events", "dropped_total", dropped, "events_delivered", r.count.Load())
			}
			if r.onDrop != nil {
				r.onDrop(ev)
			}
		}
		// Last, for CaughtUp: the event is in Events or dropped by now.
		r.consumed.Add(1)
	}
}

// CaughtUp reports when records submitted before this call have reached
// Events or been dropped. An unavailable counter must not stall a refresh.
func (r *Reader[T]) CaughtUp() func() bool {
	ready := func() bool { return true }
	q := r.kernel
	if q == nil {
		return ready
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.finished {
		return ready
	}
	consumed := r.consumed.Load()
	counts, err := q.counters()
	if err != nil || consumed >= counts.Submitted {
		return ready
	}
	// The ring is read in reservation order, but producers can submit
	// out of order. An earlier reservation can satisfy the count while
	// the submitted record still waits behind it. Ask the reader for
	// the end of the pending records whenever there is a backlog.
	if r.requested == r.flushed {
		r.requested++
		r.flushRing()
	} else {
		r.requested = r.flushed + 2
	}
	target := r.requested
	return func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return q.finished || r.flushed >= target && r.consumed.Load() >= counts.Submitted
	}
}

func (r *Reader[T]) finishFlush() {
	r.kernel.mu.Lock()
	defer r.kernel.mu.Unlock()
	r.flushed++
	if r.flushed < r.requested {
		r.flushRing()
	}
}

// Called with kernel.mu held. If the poller cannot be woken, the counter
// still covers records in the decoder and output queue.
func (r *Reader[T]) flushRing() {
	if !r.kernel.closed {
		err := r.rb.Flush()
		if err == nil {
			return
		}
		csmlog.Warn("bpf ringbuf flush failed", "err", err)
	}
	r.flushed = r.requested
}

// Close releases the underlying reader. Run will return with ringbuf.ErrClosed.
// Idempotent and safe to call concurrently with Run's own ctx-driven close.
func (r *Reader[T]) Close() error { return r.closeReader() }

// closeReader closes the underlying ringbuf reader exactly once.
func (r *Reader[T]) closeReader() error {
	r.closeOnce.Do(func() {
		if r.kernel != nil {
			r.closeErr = r.kernel.closeRing(r.rb.Close)
		} else {
			r.closeErr = r.rb.Close()
		}
	})
	return r.closeErr
}
