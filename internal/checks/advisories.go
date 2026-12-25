package checks

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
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

const (
	// maxAdvisoryLines bounds the advisories one finding spells out.
	maxAdvisoryLines = 50
	// maxPackageVersions bounds the versions of one package read from a
	// lockfile. Large real ones hold a few dozen.
	maxPackageVersions = 100
	// maxVersionLength is far above any published version.
	maxVersionLength = 100
)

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
// A nil selection indexes all dependencies, so scans can release each lockfile
// before opening the next one. A damaged feed leaves the check incomplete
// so it keeps its last findings.
func readAdvisoryFeed(ctx context.Context, owner string, f *os.File, wanted map[string]bool) advisoryIndex {
	if f == nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	ix := advisoryIndex{}
	_, err := advisory.ReadInstalled(f, func(r advisory.Record) {
		if key := advisoryKey(r.Ecosystem, r.Package); wanted[key] || wanted == nil && r.Ecosystem != advisory.WordPressPlugin {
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
	releaseVersion = regexp.MustCompile(`^[vV]?(\d+(?:\.\d+)*)([-._]?[a-zA-Z]+(?:[-._]?\d+(?:\.\d+)*)?(?:-dev)?|[-_]\d+(?:\.\d+)*)?(?:\+[a-zA-Z0-9._-]+)?$`)
	versionSuffix  = regexp.MustCompile(`^[-._]?([a-z]*)[-._]?(.*)$`)
	suffixRank     = map[string]int{"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "stable": 4, "patch": 5, "pl": 5, "p": 5}
	npmVersion     = regexp.MustCompile(`^[vV]?(\d+(?:\.\d+){0,2})(?:-([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*))?(?:\+[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?$`)
)

const releaseRank = 4

func packageOrder(ecosystem string) versionOrder {
	if ecosystem == advisory.NPM {
		return compareNPMVersions
	}
	return comparePackageVersions
}

// npm orders pre-release identifiers separately. A number precedes a word,
// and a shorter list precedes a longer list with the same prefix.
func compareNPMVersions(a, b string) (int, bool) {
	if len(a) > maxVersionLength || len(b) > maxVersionLength {
		return 0, false
	}
	x, y := npmVersion.FindStringSubmatch(a), npmVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, false
	}
	if c := semverCompare(x[1], y[1]); c != 0 {
		return c, true
	}
	left, right := x[2], y[2]
	if left == "" || right == "" {
		return strings.Compare(right, left), true
	}
	for left != "" && right != "" {
		l, lrest, _ := strings.Cut(left, ".")
		r, rrest, _ := strings.Cut(right, ".")
		ln, lt := versionNumber(l)
		rn, rt := versionNumber(r)
		switch {
		case lt == "" && rt == "":
			if c := compareNumbers(ln, rn); c != 0 {
				return c, true
			}
		case lt == "":
			return -1, true
		case rt == "":
			return 1, true
		case l != r:
			return strings.Compare(l, r), true
		}
		left, right = lrest, rrest
	}
	return strings.Compare(left, right), true
}

// comparePackageVersions orders PHP releases, including patch levels.
// Branches and links have no order.
func comparePackageVersions(a, b string) (int, bool) {
	baseA, rankA, numA, okA := splitPackageVersion(a)
	baseB, rankB, numB, okB := splitPackageVersion(b)
	if !okA || !okB {
		return 0, false
	}
	order := cmp.Or(semverCompare(baseA, baseB), cmp.Compare(rankA, rankB), semverCompare(numA, numB))
	if order == 0 {
		// A development snapshot of a beta or RC precedes that build.
		dev := func(v string) bool {
			v, _, _ = strings.Cut(v, "+")
			return strings.HasSuffix(strings.ToLower(v), "-dev")
		}
		if dev(a) != dev(b) {
			if dev(a) {
				return -1, true
			}
			return 1, true
		}
	}
	return order, true
}

func splitPackageVersion(v string) (base string, rank int, number string, ok bool) {
	if len(v) > maxVersionLength {
		return "", 0, "", false
	}
	m := releaseVersion.FindStringSubmatch(v)
	if m == nil {
		return "", 0, "", false
	}
	suffix := strings.ToLower(m[2])
	if suffix == "" {
		return m[1], releaseRank, "0", true
	}
	s := versionSuffix.FindStringSubmatch(strings.TrimSuffix(suffix, "-dev"))
	if s[1] == "x" {
		return "", 0, "", false
	}
	rank, known := suffixRank[s[1]]
	if !known && suffix != "-dev" {
		rank = suffixRank["alpha"]
	}
	return m[1], rank, cmp.Or(s[2], "0"), true
}

// installedHit is one installed package or plugin with the advisories that
// cover its version.
type installedHit struct {
	name, version, note string
	records             []advisory.Record
	bounds              []advisory.Range // one matched range per record
}

func matchPluginAdvisories(name, version string, records []advisory.Record, skip func(advisory.Record) bool) installedHit {
	hit := installedHit{name: name, version: version}
	for _, r := range records {
		covered, ok := affectedRange(version, r.Ranges, comparePackageVersions)
		if !ok || skip(r) {
			continue
		}
		hit.records = append(hit.records, r)
		hit.bounds = append(hit.bounds, covered)
	}
	return hit
}

var advisorySeverityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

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
func (h installedHit) lines(limit int) []string {
	out := []string{fmt.Sprintf("%s %s%s", h.name, h.version, h.note)}
	order := make([]int, len(h.records))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Compare(advisorySeverityRank[h.records[b].Severity], advisorySeverityRank[h.records[a].Severity])
	})
	for _, i := range order[:min(len(order), limit-1)] {
		r := h.records[i]
		fix := "no fixed version is known"
		if bound := h.bounds[i]; bound.ToInclusive && bound.To != "" {
			fix = "affected through " + bound.To
		} else if bound.To != "" {
			fix = "fixed in " + bound.To
		}
		out = append(out, strings.TrimRight(fmt.Sprintf("  - %s [%s] %s; %s %s", r.Name(), cmp.Or(r.Severity, "unrated"), cmp.Or(r.Title, "no description"), fix, r.URL), " "))
	}
	return out
}

// lockHits counts every match in a lockfile and keeps the worst ones.
type lockHits struct {
	kept    []installedHit
	total   int
	omitted int // lines of the matches not kept
}

// A package header takes one line. Keep only the advisories that could
// follow it, in severity order and in feed order within a rating.
func (l *lockHits) addRecord(h *installedHit, r advisory.Record, bound advisory.Range) {
	i := sort.Search(len(h.records), func(i int) bool {
		return advisorySeverityRank[h.records[i].Severity] < advisorySeverityRank[r.Severity]
	})
	if n := len(h.records); n == maxAdvisoryLines-1 {
		l.omitted++
		if i == n {
			return
		}
		h.records = h.records[:n-1]
		h.bounds = h.bounds[:n-1]
	}
	h.records = slices.Insert(h.records, i, r)
	h.bounds = slices.Insert(h.bounds, i, bound)
}

func (l *lockHits) add(h installedHit) {
	l.total++
	i, _ := slices.BinarySearchFunc(l.kept, h, compareHits)
	if n := len(l.kept); n == maxAdvisoryLines {
		if i == n {
			l.omitted += 1 + len(h.records)
			return
		}
		l.omitted += 1 + len(l.kept[n-1].records)
		l.kept = l.kept[:n-1]
	}
	l.kept = slices.Insert(l.kept, i, h)
}

func compareHits(a, b installedHit) int {
	return cmp.Or(cmp.Compare(advisorySeverityRank[b.worst()], advisorySeverityRank[a.worst()]),
		cmp.Compare(a.name, b.name), cmp.Compare(a.version, b.version))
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

// hitLines lists the hits, worst first, up to maxAdvisoryLines. The caller
// may have left out more lines already.
func hitLines(hits []installedHit, omitted int) string {
	slices.SortFunc(hits, compareHits)
	var lines []string
	total := omitted
	for _, h := range hits {
		total += 1 + len(h.records)
		if len(lines) < maxAdvisoryLines {
			lines = append(lines, h.lines(maxAdvisoryLines-len(lines))...)
		}
	}
	if total > len(lines) {
		lines = append(lines, fmt.Sprintf("%d more lines not shown", total-len(lines)))
	}
	return strings.Join(lines, "\n")
}

// dependencyAdvisoriesFinding reports one lockfile. A lockfile lists what may
// be installed, not what runs, so it never rates above High.
func dependencyAdvisoriesFinding(lock lockfile, ecosystem string, hits lockHits) alert.Finding {
	worst := worstOf(hits.kept)
	sev := alert.Warning
	if worst == "critical" {
		sev = alert.High
	}
	return alert.Finding{
		Severity: sev,
		Check:    dependencyAdvisoriesCheck,
		Message: fmt.Sprintf("%d vulnerable %s package%s in a lockfile of account %s: worst rating %s",
			hits.total, ecosystem, plural(hits.total), lock.account, cmp.Or(worst, "unrated")),
		Details:   fmt.Sprintf("Account: %s\nLockfile: %s\n%s", lock.account, lock.path, hitLines(hits.kept, hits.omitted)),
		DedupKey:  lock.path + "|" + worst,
		FilePath:  lock.path,
		Timestamp: time.Now(),
	}
}

func crowdedLockfileFinding(lock lockfile, pkg string) alert.Finding {
	return alert.Finding{
		Severity: alert.Warning,
		Check:    dependencyAdvisoriesCheck,
		Message:  fmt.Sprintf("Lockfile of account %s lists too many versions of %s to check: %s", lock.account, pkg, lock.path),
		Details: fmt.Sprintf("Account: %s\nLockfile: %s\nOnly the first %d versions of each package were checked. A normal lockfile holds far fewer; review it.",
			lock.account, lock.path, maxPackageVersions),
		DedupKey:  lock.path + "|crowded",
		FilePath:  lock.path,
		Timestamp: time.Now(),
	}
}

// evaluatePluginAdvisories matches the plugin inventory against the feed. The
// first result holds plugins WordPress loads that a critical advisory covers,
// the second one finding per site for the rest.
func evaluatePluginAdvisories(sites map[string]store.SitePlugins, records, own advisoryIndex, builtIn []pluginVuln, allow map[string]bool) ([]vulnMatch, []alert.Finding) {
	// The built-in list also knows what is exploited and what CSM filters.
	covered := make(map[string][]pluginVuln, len(builtIn))
	for _, v := range builtIn {
		key := advisoryKey(v.Slug, v.CVE)
		covered[key] = append(covered[key], v)
	}
	var urgent []vulnMatch
	var rest []alert.Finding
	for wpPath, site := range sites {
		var hits []installedHit
		for _, p := range site.Plugins {
			if allow[vulnAllowKey(p.Slug, p.InstalledVersion)] {
				continue
			}
			skipBuiltIn := func(r advisory.Record) bool {
				return slices.ContainsFunc(covered[advisoryKey(p.Slug, r.Name())], func(v pluginVuln) bool { return matchPluginVuln(p.InstalledVersion, v) })
			}
			local := matchPluginAdvisories(p.Slug, p.InstalledVersion, own.of(advisory.WordPressPlugin, p.Slug), skipBuiltIn)
			hit := matchPluginAdvisories(p.Slug, p.InstalledVersion, records.of(advisory.WordPressPlugin, p.Slug), func(r advisory.Record) bool {
				return skipBuiltIn(r) || slices.ContainsFunc(local.records, func(a advisory.Record) bool { return a.ID == r.ID || a.ID == r.CVE })
			})
			hit.records = append(hit.records, local.records...)
			hit.bounds = append(hit.bounds, local.bounds...)
			if len(hit.records) == 0 {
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
	var target advisory.Range
	unfixed := false
	for i, r := range hit.records {
		if r.Severity == "critical" {
			names = append(names, r.Name())
		}
		bound := hit.bounds[i]
		if bound.To == "" {
			unfixed = true
			continue
		}
		if c, _ := comparePackageVersions(bound.To, target.To); target.To == "" || c > 0 || c == 0 && bound.ToInclusive {
			target = bound
		}
	}
	remedy := "remove the plugin or replace it"
	if !unfixed {
		if target.ToInclusive {
			remedy = "update to a version above " + target.To + " or remove the plugin"
		} else {
			remedy = "update to " + target.To + " or newer, or remove the plugin"
		}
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
		Details:       fmt.Sprintf("%s\nRemediate: %s.\nPath: %s", hitLines([]installedHit{hit}, 0), remedy, wpPath),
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
		Details:   fmt.Sprintf("Path: %s\n%s", wpPath, hitLines(hits, 0)),
		DedupKey:  wpPath + "|" + worst,
		Domain:    site.Domain,
		TenantID:  site.Account,
		Timestamp: time.Now(),
	}
}
