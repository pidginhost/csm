package checks

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// Matching installed software against the downloaded advisory feed. The feed
// holds tens of thousands of entries, so its matches are grouped: one finding
// per lockfile, one per site, and one per plugin only where a critical
// advisory covers a plugin WordPress loads.

const (
	dependencyAdvisoriesCheck = "dependency_advisories"
	pluginAdvisoriesCheck     = "plugin_advisories"
)

// maxAdvisoryLines bounds the advisories one finding spells out.
const maxAdvisoryLines = 50

// advisoryIndex holds the advisories of the packages a check asked for.
type advisoryIndex map[string][]advisory.Record

func (ix advisoryIndex) of(ecosystem, pkg string) []advisory.Record {
	return ix[advisoryKey(ecosystem, pkg)]
}

// openAdvisoryFeed opens the installed feed, or returns nil when the host has
// none or does not use it.
func openAdvisoryFeed(ctx context.Context, owner string, cfg *config.Config) *os.File {
	if cfg == nil || cfg.StatePath == "" || !cfg.AdvisoriesEnabled() {
		return nil
	}
	f, err := osFS.Open(advisory.Path(cfg.StatePath))
	if err != nil {
		markScanReadError(ctx, owner, err)
		return nil
	}
	return f
}

// readAdvisoryFeed reads the advisories of the wanted packages and closes f.
// A damaged feed leaves the check incomplete, which keeps its last findings.
func readAdvisoryFeed(ctx context.Context, owner string, f *os.File, wanted map[string]bool) advisoryIndex {
	if f == nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	ix := advisoryIndex{}
	_, err := advisory.ReadInstalled(io.LimitReader(f, advisory.MaxInstalledBytes), func(r advisory.Record) {
		if key := advisoryKey(r.Ecosystem, r.Package); wanted[key] {
			ix[key] = append(ix[key], r)
		}
	})
	if err != nil {
		markCheckIncomplete(ctx, owner)
		return nil
	}
	return ix
}

// versionOrder compares two versions; false means one of them is unreadable.
type versionOrder func(a, b string) (int, bool)

// affectedRange returns the range that covers version. An unreadable version
// or bound never matches.
func affectedRange(version string, ranges []advisory.Range, order versionOrder) (advisory.Range, bool) {
	if _, ok := order(version, version); !ok {
		return advisory.Range{}, false
	}
	for _, r := range ranges {
		if r.From != "" {
			c, ok := order(version, r.From)
			if !ok || c < 0 || c == 0 && r.FromExclusive {
				continue
			}
		}
		if r.To != "" {
			c, ok := order(version, r.To)
			if !ok || c > 0 || c == 0 && !r.ToInclusive {
				continue
			}
		}
		return r, true
	}
	return advisory.Range{}, false
}

func advisoryAffects(version string, ranges []advisory.Range, order versionOrder) bool {
	_, ok := affectedRange(version, ranges, order)
	return ok
}

var (
	releaseVersion = regexp.MustCompile(`^[vV]?(\d+(?:\.\d+)*)(.*)$`)
	versionSuffix  = regexp.MustCompile(`^[-._]?([a-z]*)[-._]?((?:\d+(?:\.\d+)*)?)(.*)$`)
	// Composer's stability order, which npm's names sort into as well.
	suffixRank = map[string]int{"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "stable": 4, "patch": 5, "pl": 5, "p": 5}
)

const releaseRank = 4

// comparePackageVersions orders Composer and npm versions, pre-releases and
// patch levels included. Branches and links have no order.
// shortcut: other suffixes, npm's canary for one, rank with alpha; give npm its own order if it lists two of them for one package
func comparePackageVersions(a, b string) (int, bool) {
	baseA, rankA, numA, okA := splitPackageVersion(a)
	baseB, rankB, numB, okB := splitPackageVersion(b)
	if !okA || !okB {
		return 0, false
	}
	return cmp.Or(semverCompare(baseA, baseB), cmp.Compare(rankA, rankB), semverCompare(numA, numB)), true
}

func splitPackageVersion(v string) (base string, rank int, number string, ok bool) {
	m := releaseVersion.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return "", 0, "", false
	}
	suffix, _, _ := strings.Cut(strings.ToLower(m[2]), "+")
	if suffix == "" {
		return m[1], releaseRank, "0", true
	}
	s := versionSuffix.FindStringSubmatch(suffix)
	if s == nil || s[1] == "x" || s[1] == "" && s[2] == "" {
		return "", 0, "", false
	}
	rank, known := suffixRank[s[1]]
	if !known {
		rank = suffixRank["alpha"]
	}
	return m[1], rank, cmp.Or(s[2], "0"), true
}

// installedHit is one installed package or plugin with the advisories that
// cover its version.
type installedHit struct {
	name, version, note string
	records             []advisory.Record
	fixes               []string // per record; empty when no fix is known
}

func matchAdvisories(name, version string, records []advisory.Record, order versionOrder, skip func(advisory.Record) bool) (installedHit, bool) {
	hit := installedHit{name: name, version: version}
	for _, r := range records {
		covered, ok := affectedRange(version, r.Ranges, order)
		if !ok || skip != nil && skip(r) {
			continue
		}
		fix := covered.To
		if fix != "" && covered.ToInclusive {
			fix = "a version above " + fix
		}
		hit.records = append(hit.records, r)
		hit.fixes = append(hit.fixes, fix)
	}
	return hit, len(hit.records) > 0
}

var advisorySeverityRank = map[string]int{"critical": 3, "high": 2, "medium": 1}

func (h installedHit) worst() string {
	worst := ""
	for _, r := range h.records {
		if worst == "" || advisorySeverityRank[r.Severity] > advisorySeverityRank[worst] {
			worst = r.Severity
		}
	}
	return worst
}

// lines describes the hit, worst advisory first.
func (h installedHit) lines() []string {
	out := []string{fmt.Sprintf("%s %s%s", h.name, h.version, h.note)}
	order := make([]int, len(h.records))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Compare(advisorySeverityRank[h.records[b].Severity], advisorySeverityRank[h.records[a].Severity])
	})
	for _, i := range order {
		r := h.records[i]
		fix := "no fixed version is known"
		if h.fixes[i] != "" {
			fix = "fixed in " + h.fixes[i]
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("  - %s [%s] %s; %s %s", r.Name(), cmp.Or(r.Severity, "unrated"), cmp.Or(r.Title, "no description"), fix, r.URL)))
	}
	return out
}

func worstOf(hits []installedHit) string {
	worst := ""
	for _, h := range hits {
		if w := h.worst(); worst == "" || advisorySeverityRank[w] > advisorySeverityRank[worst] {
			worst = w
		}
	}
	return worst
}

// hitLines lists the hits, worst first, up to maxAdvisoryLines.
func hitLines(hits []installedHit) string {
	slices.SortFunc(hits, func(a, b installedHit) int {
		return cmp.Or(cmp.Compare(advisorySeverityRank[b.worst()], advisorySeverityRank[a.worst()]),
			cmp.Compare(a.name, b.name), cmp.Compare(a.version, b.version))
	})
	var lines []string
	for _, h := range hits {
		lines = append(lines, h.lines()...)
	}
	if len(lines) > maxAdvisoryLines {
		lines = append(lines[:maxAdvisoryLines:maxAdvisoryLines], fmt.Sprintf("%d more lines not shown", len(lines)-maxAdvisoryLines))
	}
	return strings.Join(lines, "\n")
}

// dependencyAdvisoriesFinding reports one lockfile. A lockfile lists what may
// be installed, not what runs, so it never rates above High.
func dependencyAdvisoriesFinding(lock lockfile, ecosystem string, hits []installedHit) alert.Finding {
	worst := worstOf(hits)
	sev := alert.Warning
	if worst == "critical" {
		sev = alert.High
	}
	return alert.Finding{
		Severity: sev,
		Check:    dependencyAdvisoriesCheck,
		Message: fmt.Sprintf("%d vulnerable %s package%s in a lockfile of account %s: worst rating %s",
			len(hits), ecosystem, plural(len(hits)), lock.account, cmp.Or(worst, "unrated")),
		Details:   fmt.Sprintf("Account: %s\nLockfile: %s\n%s", lock.account, lock.path, hitLines(hits)),
		DedupKey:  lock.path + "|" + worst,
		FilePath:  lock.path,
		Timestamp: time.Now(),
	}
}

// evaluatePluginAdvisories matches the plugin inventory against the feed. The
// first result holds plugins WordPress loads that a critical advisory covers,
// the second one finding per site for the rest.
func evaluatePluginAdvisories(sites map[string]store.SitePlugins, records advisoryIndex, builtIn []pluginVuln, allow map[string]bool) ([]vulnMatch, []alert.Finding) {
	// The built-in list also knows what is exploited and what CSM filters.
	covered := make(map[string]bool, len(builtIn))
	for _, v := range builtIn {
		covered[advisoryKey(v.Slug, v.CVE)] = true
	}
	var urgent []vulnMatch
	var rest []alert.Finding
	for wpPath, site := range sites {
		var hits []installedHit
		for _, p := range site.Plugins {
			if allow[vulnAllowKey(p.Slug, p.InstalledVersion)] {
				continue
			}
			hit, ok := matchAdvisories(p.Slug, p.InstalledVersion, records.of(advisory.WordPressPlugin, p.Slug), comparePluginVersions,
				func(r advisory.Record) bool { return r.CVE != "" && covered[advisoryKey(p.Slug, r.CVE)] })
			if !ok {
				continue
			}
			active := vulnPluginActive(p.Status)
			if active && hit.worst() == "critical" {
				urgent = append(urgent, vulnMatch{finding: criticalPluginFinding(wpPath, site, hit), active: true})
				continue
			}
			if !active {
				hit.note = " (inactive)"
			}
			hits = append(hits, hit)
		}
		if len(hits) > 0 {
			rest = append(rest, pluginAdvisoriesFinding(wpPath, site, hits))
		}
	}
	return urgent, rest
}

func criticalPluginFinding(wpPath string, site store.SitePlugins, hit installedHit) alert.Finding {
	var names []string
	target := ""
	for i, r := range hit.records {
		if r.Severity == "critical" {
			names = append(names, r.Name())
		}
		if c, ok := comparePluginVersions(hit.fixes[i], target); target == "" || ok && c > 0 {
			target = hit.fixes[i]
		}
	}
	remedy := "remove the plugin or replace it"
	if target != "" && !slices.Contains(hit.fixes, "") {
		remedy = "update to " + target + " or newer, or remove the plugin"
	}
	extra := ""
	if len(names) > 1 {
		extra = fmt.Sprintf(" and %d more", len(names)-1)
	}
	return alert.Finding{
		CoverageScope: state.SiteScopes(wpPath),
		Severity:      alert.Critical,
		Check:         "vulnerable_plugins",
		Message:       fmt.Sprintf("Known-vulnerable plugin %s %s (%s%s) on %s", hit.name, hit.version, names[0], extra, site.Domain),
		Details:       fmt.Sprintf("%s\nRemediate: %s.\nPath: %s", hitLines([]installedHit{hit}), remedy, wpPath),
		DedupKey:      strings.Join([]string{wpPath, hit.name, hit.version, names[0]}, "|"),
		Domain:        site.Domain,
		TenantID:      site.Account,
		Timestamp:     time.Now(),
	}
}

func pluginAdvisoriesFinding(wpPath string, site store.SitePlugins, hits []installedHit) alert.Finding {
	worst := worstOf(hits)
	sev := alert.Warning
	if advisorySeverityRank[worst] >= advisorySeverityRank["high"] {
		sev = alert.High
	}
	return alert.Finding{
		CoverageScope: state.SiteScopes(wpPath),
		Severity:      sev,
		Check:         pluginAdvisoriesCheck,
		Message: fmt.Sprintf("%d plugin%s with known vulnerabilities on %s (%s): worst rating %s",
			len(hits), plural(len(hits)), site.Domain, site.Account, cmp.Or(worst, "unrated")),
		Details:   fmt.Sprintf("Path: %s\n%s", wpPath, hitLines(hits)),
		DedupKey:  wpPath + "|" + worst,
		Domain:    site.Domain,
		TenantID:  site.Account,
		Timestamp: time.Now(),
	}
}
