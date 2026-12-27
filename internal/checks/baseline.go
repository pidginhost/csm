package checks

import (
	"context"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

type baselineBatchKey struct{}

func withBaselineBatch(ctx context.Context, st *state.Store) context.Context {
	if st.Baselining() && store.Global() != nil {
		return context.WithValue(ctx, baselineBatchKey{}, st.BaselineBatch())
	}
	return ctx
}

func baselineBatch(ctx context.Context) *store.BaselineBatch {
	if ctx == nil {
		return nil
	}
	batch, _ := ctx.Value(baselineBatchKey{}).(*store.BaselineBatch)
	return batch
}

// recordMailRuleHash makes hash the reference for the next audit. A manual scan
// leaves a new file unrecorded, so the scheduled one still reports it.
func recordMailRuleHash(ctx context.Context, db *store.DB, key, hash string, isNew bool) error {
	batch := baselineBatch(ctx)
	if isNew && batch == nil && previewScan(ctx, nil) {
		return nil
	}
	return batch.SetForwarderHash(db, key, hash)
}

// finishMailAudit starts the interval to the next audit. A manual scan can
// complete the first inventory, but leaves the scheduled audit due.
func finishMailAudit(ctx context.Context, st *state.Store, db *store.DB, key string) error {
	if !previewScan(ctx, st) {
		return st.BaselineBatch().Refresh(db, key)
	}
	if db.GetMetaString(key) != "" {
		return nil
	}
	return db.SetMetaString(key, time.Unix(0, 0).UTC().Format(time.RFC3339))
}

// filepath.Glob hides directory read failures. Before retiring missing
// references, require a walk that distinguishes absence from a failed read.
func inventoryGlob(baseline bool, pattern string) ([]string, bool) {
	if baseline {
		return checkedWebRootGlob(pattern)
	}
	files, err := osFS.Glob(pattern)
	return files, err == nil
}

func inventoryHomeGlob(ctx context.Context, baseline bool, parts ...string) ([]string, bool) {
	if !baseline || AccountFromContext(ctx) != "" {
		files, err := homeGlob(ctx, parts...)
		return files, err == nil
	}
	patterns, err := accountScanPatterns(filepath.Join("*", filepath.Join(parts...)))
	complete := err == nil
	var files []string
	for _, pattern := range patterns {
		matches, ok := checkedAccountGlob(pattern)
		files = append(files, matches...)
		complete = complete && ok
	}
	return files, complete
}
