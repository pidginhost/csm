package checks

import (
	"context"
	"sync"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

type wpInventoryCycle struct {
	mu    sync.Mutex
	calls map[pluginInventoryKey]*pluginCacheRefreshCall
}

type pluginInventoryKey struct {
	db    *store.DB
	scope string
}

// A refresh can have waiters in another scan with independent coverage
// collectors. Publish the outcome before waking any of them.
type pluginRefreshResult struct {
	finished, fresh, historyFailed bool
	unread                         map[string]bool
	skipped                        map[string]string
	discovered                     map[string]bool
}

func (r pluginRefreshResult) apply(ctx context.Context) bool {
	if !r.finished || ctx.Err() != nil {
		markWholeCheckIncomplete(ctx, "outdated_plugins")
		markWholeCheckIncomplete(ctx, "vulnerable_plugins")
	}
	scope := AccountFromContext(ctx)
	for path := range r.unread {
		if scope == "" || wpConfigUser(path) == scope {
			markPluginSiteUnread(ctx, path)
		}
	}
	for dir, site := range r.skipped {
		if scope == "" || wpConfigUser(dir) == scope {
			markSiteSkipped(ctx, "outdated_plugins", skippedDir{dir, site})
			markSiteSkipped(ctx, "vulnerable_plugins", skippedDir{dir, site})
		}
	}
	for root := range r.discovered {
		if scope == "" || wpConfigUser(root) == scope {
			markDiscoveredSite(ctx, "outdated_plugins", root)
			markDiscoveredSite(ctx, "vulnerable_plugins", root)
		}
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
	key := pluginInventoryKey{db, AccountFromContext(ctx)}
	inventory.mu.Lock()
	if call := inventory.calls[key]; call != nil {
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
		inventory.calls = make(map[pluginInventoryKey]*pluginCacheRefreshCall)
	}
	inventory.calls[key] = call
	inventory.mu.Unlock()
	defer close(call.done)
	call.result = ensurePluginCacheFreshShared(ctx, cfg, db)
	return call.result.apply(ctx)
}
