package checks

import (
	"context"
	"maps"

	"github.com/pidginhost/csm/internal/state"
)

// The catalog covers the schema regardless of which site named it.
// Token searches cover only the site's users and can fail independently.
type dbObjectCoverage struct {
	complete                 map[string]bool
	catalogRoots, tokenRoots map[string][]string
	tokenGaps                []string
}

func (c *dbObjectCoverage) record(account, schema, root string, read bool) (string, string) {
	if c.complete == nil {
		c.complete = make(map[string]bool)
		c.catalogRoots = make(map[string][]string)
		c.tokenRoots = make(map[string][]string)
	}
	db := wpDBCreds{dbName: schema}
	catalog := dbContentDedupKey("", db, "")
	site := dbContentDedupKey(account, db, "")
	c.catalogRoots[catalog] = append(c.catalogRoots[catalog], root)
	c.tokenRoots[site] = append(c.tokenRoots[site], root)
	if read {
		c.complete[catalog] = true
		// Older catalog findings carried the same unit as token findings.
		c.complete[site] = true
	}
	return state.PrivateUnitScope(catalog, root), state.UnitScope(site, root)
}

const dbCatalogCoverage = "db_object_catalog"

func (c *dbObjectCoverage) finish(ctx context.Context) {
	paths, _ := ctx.Value(coveragePathCollectorContextKey{}).(*coveragePathCollector)
	if paths != nil {
		// Freeze catalog gaps before adding the token-only gaps to the
		// check's unread-site report. Include discovery failures and aliases.
		paths.mu.Lock()
		if paths.sitesByOwner == nil {
			paths.sitesByOwner = make(map[string]map[string]bool)
		}
		paths.sitesByOwner[dbCatalogCoverage] = maps.Clone(paths.sitesByOwner["db_objects"])
		paths.mu.Unlock()
		recordCompletedCoverageScopes(ctx, dbCatalogCoverage, c.complete)
		recordUnreadUnits(ctx, dbCatalogCoverage, c.catalogRoots)
	}
	for _, root := range c.tokenGaps {
		markSiteUnread(ctx, "db_objects", root)
	}
	recordUnreadUnits(ctx, "db_objects", c.tokenRoots)
}
