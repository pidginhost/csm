package daemon

import (
	"sync"
	"sync/atomic"

	"github.com/pidginhost/csm/internal/alert"
)

const outboundConfirmMax = 256

// outboundConfirmer checks an outbound connection of a system account again
// before it is reported. The account can be a proxy on its way to a backend
// that CSM has not verified yet, and verifying reads files and asks DNS, which
// the event loop must not wait for.
type outboundConfirmer struct {
	wg      sync.WaitGroup
	pending atomic.Int32
}

// report emits f, after unexplained confirms it where that is needed. With too
// many checks waiting it emits f at once: a doubt is reported, never dropped.
func (c *outboundConfirmer) report(f alert.Finding, uid uint32, unexplained func() bool, emit func(alert.Finding)) {
	if f.Check != "user_outbound_connection" || uid >= 1000 {
		emit(f)
		return
	}
	if c.pending.Add(1) > outboundConfirmMax {
		c.pending.Add(-1)
		emit(f)
		return
	}
	c.wg.Go(func() {
		defer c.pending.Add(-1)
		if unexplained() {
			emit(f)
		}
	})
}

func (c *outboundConfirmer) wait() { c.wg.Wait() }
