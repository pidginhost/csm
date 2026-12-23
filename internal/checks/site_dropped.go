package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

const (
	siteDroppedCheck    = "site_dropped"
	siteDroppedStateKey = "_site_dropped_known"
	// siteDroppedCollapseCap is how many sites may share one owner or server
	// before one row stands for them: a single fault must not fill the findings
	// list and the alert with one row per site. It also bounds the sites such a
	// row lists.
	siteDroppedCollapseCap = 10
	siteDroppedServerRow   = "server:"
)

var (
	// siteDroppedRecordCap bounds the stored sites. At the bound the known ones
	// stay, so nobody can push a site out by adding others.
	siteDroppedRecordCap = 5000
	siteDroppedWarn      = csmlog.Warn
	siteDroppedMu        sync.Mutex
)

// knownSite is a site an earlier scan found in the web server configuration.
// Every path is in EscapeSiteText form: plain JSON would replace invalid
// UTF-8, and the site would never be found again.
type knownSite struct {
	Path string `json:"path"`
	// Declared lists the configured paths that led here. A release link keeps
	// its declared path while the directory behind it changes.
	Declared []string             `json:"declared"`
	Servers  []platform.WebServer `json:"servers"`
	Owner    string               `json:"owner"`
	// Rows are the rows that last reported this dropped site, each with the
	// digest of the sites it stood for, empty for a row of its own. The site is
	// forgotten once every one of them is dismissed as it was.
	Rows map[string]string `json:"rows,omitempty"`
}

type droppedSite struct {
	knownSite
	cause, remedy string
	// groups are the shared rows this site belongs to. They stand for it once
	// they are large enough, or always when a server is down.
	groups []string
	down   bool
}

type knownSitesKey struct{}

// Another check can finish the shared discovery before this check starts.
// Keep the history that preceded that discovery.
func withKnownSites(ctx context.Context, store *state.Store) context.Context {
	if store == nil || platform.Detect().Panel != platform.PanelNone {
		return ctx
	}
	raw, _ := store.GetRaw(siteDroppedStateKey)
	return context.WithValue(ctx, knownSitesKey{}, raw)
}

// CheckSiteDropped warns when a site that an earlier scan found is no longer
// part of this scan's discovery. Each run reports every such site again, so an
// interrupted or repeated run loses none.
func CheckSiteDropped(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	if store == nil || platform.Detect().Panel != platform.PanelNone {
		return nil
	}
	// Load before discovery: a site that a parallel run adds meanwhile must
	// not look dropped here.
	raw, ok := ctx.Value(knownSitesKey{}).(string)
	if !ok {
		raw, _ = store.GetRaw(siteDroppedStateKey)
	}
	snap := siteRootsFrom(ctx, cfg)
	if snap.unfinished() {
		markCheckIncomplete(ctx, siteDroppedCheck)
		return nil
	}

	current := servedSites(snap)
	known := loadKnownSites(raw)
	// Serialize only the comparison and update, never discovery.
	siteDroppedMu.Lock()
	defer siteDroppedMu.Unlock()
	if ctx.Err() != nil {
		markCheckIncomplete(ctx, siteDroppedCheck)
		return nil
	}
	var concurrent []knownSite
	toSave := current
	if latest, _ := store.GetRaw(siteDroppedStateKey); latest != raw {
		markCheckIncomplete(ctx, siteDroppedCheck)
		// A site already saved can still explain where a declaration moved.
		toSave = maps.Clone(current)
		known, concurrent = mergeSiteHistory(known, loadKnownSites(latest), toSave)
	}
	dropped, kept := compareSites(known, current, snap, func(row, digest string) bool {
		return store.Acknowledged(alert.Finding{Check: siteDroppedCheck, DedupKey: row, ContentSHA256: digest})
	})
	findings := droppedSiteFindings(dropped, snap.Problems())
	if ctx.Err() != nil {
		markCheckIncomplete(ctx, siteDroppedCheck)
		return nil
	}

	// Whatever a dismissal covers was left out above, so one that still names a
	// reported row is stale.
	var reported []string
	for _, f := range findings {
		reported = append(reported, f.Key())
	}
	store.RearmDismissedFindings(reported)
	for _, d := range dropped {
		kept = append(kept, d.knownSite)
	}
	storeKnownSites(store, known, append(kept, concurrent...), toSave)
	return findings
}

// A parallel scan may have added, updated or dismissed sites while this one
// was discovering them. Keep those decisions. Only unchanged records can be
// judged against this snapshot, and a site new to both runs can still be added.
func mergeSiteHistory(before, latest []knownSite, current map[string]knownSite) (unchanged, concurrent []knownSite) {
	previous := make(map[string]knownSite, len(before))
	for _, site := range before {
		previous[site.Path] = site
	}
	for _, site := range latest {
		old, ok := previous[site.Path]
		delete(previous, site.Path)
		if ok && old.Owner == site.Owner && slices.Equal(old.Declared, site.Declared) &&
			slices.Equal(old.Servers, site.Servers) && maps.Equal(old.Rows, site.Rows) {
			unchanged = append(unchanged, site)
		} else {
			concurrent = append(concurrent, site)
			delete(current, site.Path)
		}
	}
	for path := range previous {
		delete(current, path)
	}
	return unchanged, concurrent
}

// unfinished reports a discovery that says nothing about the host: cancelled,
// panicked, or on a host that turned out to have a panel.
func (s SiteRoots) unfinished() bool {
	return !s.Complete && len(s.Issues) == 0 ||
		slices.ContainsFunc(s.Issues, func(i SiteIssue) bool { return i.Remedy == remedySiteCancelled })
}

// servedSites returns the sites a web server declares, by path. One known
// only from account_roots is on the operator's own list.
func servedSites(snap SiteRoots) map[string]knownSite {
	sites := make(map[string]knownSite)
	for _, root := range snap.Roots {
		if !serverDeclaredSite(root) {
			continue
		}
		site := knownSite{Path: EscapeSiteText(root.Path), Owner: EscapeSiteText(root.Account)}
		if site.Owner == "" {
			site.Owner = fmt.Sprintf("UID %d", root.UID)
		}
		for _, src := range root.Sources {
			if src.mapped != "" {
				site.Declared = append(site.Declared, EscapeSiteText(src.mapped))
				site.Servers = append(site.Servers, src.Family)
			}
		}
		slices.Sort(site.Declared)
		slices.Sort(site.Servers)
		site.Declared, site.Servers = slices.Compact(site.Declared), slices.Compact(site.Servers)
		sites[site.Path] = site
	}
	return sites
}

// compareSites splits the known sites that no server declares now into those
// dropped from discovery and those a scan still covers. In neither are a site
// whose declared path leads to another directory, because it has moved, and
// one whose rows are all dismissed.
func compareSites(known []knownSite, current map[string]knownSite, snap SiteRoots, dismissed func(row, digest string) bool) (dropped []droppedSite, present []knownSite) {
	roots := make(map[string]bool, len(snap.Roots))
	for _, root := range snap.Roots {
		roots[EscapeSiteText(root.Path)] = true
	}
	resolved := make(map[string]bool)
	for _, site := range current {
		for _, path := range site.Declared {
			resolved[path] = true
		}
	}
	problems := snap.Problems()
	refused := refusedPaths(problems)

	for _, site := range known {
		if _, ok := current[site.Path]; ok {
			continue
		}
		var refusal *SiteIssue
		moved := false
		for _, path := range site.Declared {
			if resolved[path] {
				moved = true
			} else if refusal == nil {
				refusal = refused[path]
			}
		}
		if moved && refusal == nil && !roots[site.Path] {
			continue
		}
		if siteWithin(site.Path, roots) {
			site.Rows = nil
			present = append(present, site)
			continue
		}

		d := droppedSite{knownSite: site}
		d.Rows = make(map[string]string)
		ownRow := false
		for row, digest := range site.Rows {
			if dismissed(row, digest) {
				d.Rows[row] = digest
			}
			ownRow = ownRow || !strings.HasPrefix(row, siteDroppedServerRow)
		}
		if len(site.Rows) > 0 && len(d.Rows) == len(site.Rows) {
			continue
		}
		// A site that was gone before its server went down keeps its own row.
		if refusal == nil && !ownRow {
			for _, server := range site.Servers {
				row := siteDroppedServerRow + string(server)
				if _, done := d.Rows[row]; !done && slices.Contains(snap.down, server) {
					d.groups = append(d.groups, row)
				}
			}
			d.down = len(d.groups) > 0
		}
		issue := refusal
		switch {
		case d.down:
			// The row of each server gives the reason.
		case refusal != nil:
			d.cause = "The web server configuration still names this site, but CSM cannot use it: " + refusal.Message() + "."
			d.remedy = refusal.Remedy
		case !snap.Complete:
			gap := hidingIssue(problems, site.Servers[0])
			issue = &gap
			d.cause = "CSM found no declaration for this site, but could not read everything: " + gap.Message() + "."
			d.remedy = gap.Remedy
		default:
			d.cause = "No web server declaration leads to an existing site here."
			d.remedy = "If the site is still in use, restore its configuration, or add the directory to account_roots, " + AccountRootsSteps + "."
		}
		if !d.down {
			d.groups = []string{"owner:" + site.Owner}
			// A tenant can cause a problem of one path or home, which must not
			// merge owners. Any other, or unreadable account records, can cost
			// sites of every owner.
			hostWide := issue != nil && (issue.Source.mapped == "" || issue.Remedy == remedySiteRootOwner)
			if hostWide && !slices.Contains(snap.down, site.Servers[0]) {
				d.groups = []string{siteDroppedServerRow + string(site.Servers[0])}
			}
		}
		dropped = append(dropped, d)
	}
	return dropped, present
}

// refusedPaths maps each declared path CSM could not use to its first issue.
func refusedPaths(problems []SiteIssue) map[string]*SiteIssue {
	refused := make(map[string]*SiteIssue)
	for i, issue := range problems {
		paths := issue.Source.folders
		if paths == nil && issue.Source.mapped != "" {
			paths = []string{issue.Source.mapped}
		}
		for _, path := range paths {
			if path = EscapeSiteText(path); refused[path] == nil {
				refused[path] = &problems[i]
			}
		}
	}
	return refused
}

func siteWithin(path string, roots map[string]bool) bool {
	for {
		if roots[path] {
			return true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
}

// hidingIssue picks the gap that best explains a missing declaration of
// server: one of that server that can hide any site, then any gap of that
// server, then the first one.
func hidingIssue(problems []SiteIssue, server platform.WebServer) SiteIssue {
	best, rank := problems[0], 0
	for _, issue := range problems {
		if issue.Severity != SiteIssueGap || issue.Source.Family != server {
			continue
		}
		if issue.Source.mapped == "" {
			return issue
		}
		if rank == 0 {
			best, rank = issue, 1
		}
	}
	return best
}

// droppedSiteFindings gives each dropped site a row of its own, or one row per
// server that is down and per group above the cap. It notes the row in every
// site it stands for.
func droppedSiteFindings(dropped []droppedSite, problems []SiteIssue) (findings []alert.Finding) {
	members := make(map[string][]droppedSite)
	for _, d := range dropped {
		for _, group := range d.groups {
			members[group] = append(members[group], d)
		}
	}
	for _, group := range slices.Sorted(maps.Keys(members)) {
		sites := members[group]
		kind, name, _ := strings.Cut(group, ":")
		down := slices.ContainsFunc(sites, func(d droppedSite) bool { return d.down })
		if !down && len(sites) <= siteDroppedCollapseCap {
			for _, d := range sites {
				f := siteDroppedFinding("Site no longer scanned: "+d.Path, "site:"+d.Path, d.cause, d.remedy)
				f.FilePath = d.Path
				d.Rows[f.DedupKey] = ""
				findings = append(findings, f)
			}
			continue
		}
		if down {
			cause, remedy := serverDownText(problems, platform.WebServer(name))
			for i := range sites {
				sites[i].cause, sites[i].remedy = cause, remedy
			}
		}
		message := fmt.Sprintf("Sites of %s no longer scanned: %d", name, len(sites))
		if kind == "owner" {
			message = fmt.Sprintf("Sites owned by %s no longer scanned: %d", name, len(sites))
		}
		f := siteDroppedFinding(message, group, siteDroppedList(sites)...)
		var paths []string
		for _, d := range sites {
			paths = append(paths, d.Path)
		}
		f.ContentSHA256 = hashBytes([]byte(strings.Join(paths, "\n")))
		for _, d := range sites {
			d.Rows[group] = f.ContentSHA256
		}
		findings = append(findings, f)
	}
	return findings
}

func siteDroppedFinding(message, row string, details ...string) alert.Finding {
	return alert.Finding{
		Severity: alert.Warning, Check: siteDroppedCheck, Message: message, DedupKey: row,
		Details: strings.Join(append(details, "If this is intended, dismiss this finding."), "\n"),
	}
}

// siteDroppedList names the first sites of a group. A cause they all share is
// given once.
func siteDroppedList(sites []droppedSite) []string {
	shared := !slices.ContainsFunc(sites, func(d droppedSite) bool { return d.cause != sites[0].cause })
	shown := sites[:min(len(sites), siteDroppedCollapseCap)]
	var lines, remedies []string
	if shared {
		lines = append(lines, sites[0].cause)
	}
	for _, d := range shown {
		line := "- " + d.Path
		if !shared {
			line += ": " + d.cause
		}
		lines = append(lines, line)
		if !slices.Contains(remedies, d.remedy) {
			remedies = append(remedies, d.remedy)
		}
	}
	if more := len(sites) - len(shown); more > 0 {
		lines = append(lines, fmt.Sprintf("and %d more", more))
	}
	return append(lines, remedies...)
}

// serverDownText explains why no site of server was found. A stopped server
// is no discovery problem, so csm doctor has no text for it.
func serverDownText(problems []SiteIssue, server platform.WebServer) (cause, remedy string) {
	for _, issue := range problems {
		if issue.Severity == SiteIssueGap && issue.Source.Family == server {
			return fmt.Sprintf("CSM could not read the sites of %s: %s.", server, issue.Message()), issue.Remedy
		}
	}
	return fmt.Sprintf("The %s service is stopped, so CSM does not look for its sites.", server), "Start the service if it should serve these sites."
}

func loadKnownSites(raw string) []knownSite {
	if raw == "" {
		return nil
	}
	var known []knownSite
	if err := json.Unmarshal([]byte(raw), &known); err != nil {
		siteDroppedWarn("the stored list of found sites cannot be read; this scan starts a new one", "err", err)
		return nil
	}
	usable := slices.DeleteFunc(known, func(s knownSite) bool { return s.Path == "" || len(s.Servers) == 0 })
	if n := len(known) - len(usable); n > 0 {
		siteDroppedWarn("the stored list of found sites has entries that cannot be used; they are dropped", "count", n)
	}
	return usable
}

// storeKnownSites saves the sites of this scan and the earlier ones still
// missing or covered.
func storeKnownSites(store *state.Store, known, kept []knownSite, current map[string]knownSite) {
	next := slices.Clone(kept)
	for _, site := range known {
		if found, ok := current[site.Path]; ok {
			next = append(next, found)
			delete(current, site.Path)
		}
	}
	added := slices.Sorted(maps.Keys(current))
	room := max(siteDroppedRecordCap-len(next), 0)
	if len(added) > room {
		siteDroppedWarn("too many sites to remember; no warning will follow if the others drop out", "limit", siteDroppedRecordCap, "not_stored", len(added)-room)
		added = added[:room]
	}
	for _, path := range added {
		next = append(next, current[path])
	}
	slices.SortFunc(next, func(a, b knownSite) int { return strings.Compare(a.Path, b.Path) })
	raw, err := json.Marshal(next)
	if err == nil {
		err = store.SetRawAndSave(siteDroppedStateKey, string(raw))
	}
	if err != nil {
		siteDroppedWarn("the list of found sites was not saved", "err", err)
	}
}
