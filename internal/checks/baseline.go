package checks

import (
	"context"
	"path/filepath"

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
		matches, ok := checkedWebRootGlob(pattern)
		files = append(files, matches...)
		complete = complete && ok
	}
	return files, complete
}
