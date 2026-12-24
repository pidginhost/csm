package checks

import (
	"context"
	"sync"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

type wpInventoryCycle struct {
	mu    sync.Mutex
	calls map[*store.DB]*pluginCacheRefreshCall
}

// A refresh can have waiters in another scan with independent coverage
// collectors. Publish the outcome before waking any of them.
type pluginRefreshResult struct {
	finished, fresh, historyFailed bool
	unread                         map[string]bool
}

func (r pluginRefreshResult) apply(ctx context.Context) bool {
	if !r.finished || ctx.Err() != nil {
		markWholeCheckIncomplete(ctx, "outdated_plugins")
		markWholeCheckIncomplete(ctx, "vulnerable_plugins")
	}
	for path := range r.unread {
		markPluginSiteUnread(ctx, path)
	}
	if r.historyFailed {
		markWholeCheckIncomplete(ctx, "wp_plugin_inventory")
	}
	return r.fresh
}

// ensurePluginCacheFresh reuses one refresh result for all consumers in a
// scan, even if the first consumer has finished before the next one starts.
func ensurePluginCacheFresh(ctx context.Context, cfg *config.Config, db *store.DB) bool {
	cycle := wpInstallCacheFrom(ctx)
	if cycle == nil {
		return ensurePluginCacheFreshShared(ctx, cfg, db).apply(ctx)
	}
	inventory := &cycle.inventory
	inventory.mu.Lock()
	if call := inventory.calls[db]; call != nil {
		inventory.mu.Unlock()
		select {
		case <-call.done:
			return call.result.apply(ctx)
		case <-ctx.Done():
			return pluginRefreshResult{}.apply(ctx)
		}
	}
	call := &pluginCacheRefreshCall{done: make(chan struct{})}
	if inventory.calls == nil {
		inventory.calls = make(map[*store.DB]*pluginCacheRefreshCall)
	}
	inventory.calls[db] = call
	inventory.mu.Unlock()
	defer close(call.done)
	call.result = ensurePluginCacheFreshShared(ctx, cfg, db)
	return call.result.apply(ctx)
}
