package checks

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/store"
)

// externalScriptHosts returns the hosts of every <script src> in content
// that is neither a known-safe service nor structurally malicious. The
// structural classifier already reports the latter as Critical; the former
// are pre-approved. What remains is an unremarkable external host, which is
// exactly the shape a careful injection takes and which no other signal
// covers.
func externalScriptHosts(content string) []string {
	return ordinaryScriptHosts(scriptSrcURLs(content))
}

func ordinaryScriptHosts(urls []string) []string {
	var hosts []string
	seen := map[string]bool{}
	for _, raw := range urls {
		if isSafeScriptDomain(raw) {
			continue
		}
		if bad, _ := scriptSrcMaliciousReason(raw); bad {
			continue
		}
		normalised := raw
		if strings.HasPrefix(normalised, "//") {
			normalised = "https:" + normalised
		}
		u, err := url.Parse(normalised)
		if err != nil || u == nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	return hosts
}

// newExternalScriptFindings reports, as a Warning, each external script host
// in an option value that firstSeen has not recorded before. Severity stays
// below the auto-response threshold: this is a "look at this" signal, not
// proof of injection. The value is batch output. firstSeen is told whether a
// new host would be reported or only recorded.
//
// An inventory taken before CSM read stored markup lacks those hosts. Until
// one scan has added them, only a host in a plain tag counts as new.
func newExternalScriptFindings(user string, creds wpDBCreds, prefix, option, value string, storedKnown bool, limit int, firstSeen func(option, host string, report bool) bool) []alert.Finding {
	var findings []alert.Finding
	content := mysqlclient.BatchUnescape(value)
	var plain map[string]bool
	if !storedKnown {
		// Earlier scans matched batch output. Even literal newlines
		// between src and its value were still escaped at that point.
		plain = make(map[string]bool)
		for _, host := range ordinaryScriptHosts(plainScriptURLs(value)) {
			plain[host] = true
		}
	}
	for _, host := range externalScriptHosts(content) {
		report := limit != 0 && (storedKnown || plain[host])
		if !firstSeen(option, host, report) || !report {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "db_options_new_external_script",
			Message:  fmt.Sprintf("New external script host in wp_options '%s' (account: %s): %s", option, user, host),
			Details: dbContentFindingDetails(creds, prefix,
				fmt.Sprintf("Option: %s", option),
				fmt.Sprintf("Script host: %s", host),
				fmt.Sprintf("Content preview: %s", truncateDB(value, 200)),
				"First appearance of this host since the site's baseline; verify it is a service the site owner added."),
			DedupKey: dbContentDedupKey(user, creds, prefix,
				fmt.Sprintf("Option: %s", option),
				fmt.Sprintf("Script host: %s", host),
				fmt.Sprintf("Content preview: %s", truncateDB(value, 200)),
				"First appearance of this host since the site's baseline; verify it is a service the site owner added."),
		})
		// Stop before firstSeen acknowledges any deferred host. A zero
		// limit records the whole page without issuing warnings.
		if len(findings) == limit {
			break
		}
	}
	return findings
}

// externalScriptSiteKey identifies one WordPress install's options table in
// the first-seen store.
func externalScriptSiteKey(dbName, prefix string) string {
	return dbName + "|" + prefix
}

// keepsScriptInventory reports that a manual scan must not add to the site's
// inventory. The scheduled scan still has to report or accept what it lacks.
func keepsScriptInventory(ctx context.Context, db *store.DB, site string) bool {
	return previewScan(ctx, nil) && db.ExternalScriptsBaselined(site)
}

// storeFirstSeen adapts the bbolt store to the firstSeen callback; without a
// store nothing is ever new, so the scan stays silent rather than reporting
// every host on every cycle. A reported host is recorded only once the scan
// delivers its finding, in one write for the whole check.
func storeFirstSeen(ctx context.Context, site string) func(option, host string, report bool) bool {
	db := store.Global()
	if db == nil {
		return func(string, string, bool) bool { return false }
	}
	baselined := db.ExternalScriptsBaselined(site)
	keep := keepsScriptInventory(ctx, db, site)
	var claims *checkClaims
	if ctx != nil {
		claims, _ = ctx.Value(checkClaimsKey{}).(*checkClaims)
	}
	if claims == nil {
		claims = &checkClaims{}
	}
	return func(option, host string, report bool) bool {
		// Different logins can read the same table in one check. Even an
		// inventory-only repeat must leave a pending warning to delivery.
		script := store.ExternalScript{Site: site, Option: option, Host: host}
		if claims.newScripts[script] || db.ExternalScriptSeen(site, option, host) {
			return false
		}
		if baselined && report {
			if claims.newScripts == nil {
				claims.newScripts = make(map[store.ExternalScript]bool)
			}
			claims.newScripts[script] = true
			if len(claims.newScripts) == 1 {
				onScanDelivery(ctx, nil, func() {
					_ = db.MarkExternalScriptsSeen(slices.Collect(maps.Keys(claims.newScripts)), time.Now())
					claims.newScripts = nil
				})
			}
		} else if !keep {
			_, _ = db.MarkExternalScriptSeen(site, option, host, time.Now())
		}
		return baselined
	}
}
