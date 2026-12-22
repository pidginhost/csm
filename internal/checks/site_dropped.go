package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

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
	// before one row stands for them: a single fault must not spend the whole
	// alerts.max_per_hour budget. It also bounds the sites such a row lists.
	siteDroppedCollapseCap = 10
)

var (
	// siteDroppedRecordCap bounds the stored sites. At the bound the known ones
	// stay, so nobody can push a site out by adding others.
	siteDroppedRecordCap = 5000
	siteDroppedWarn      = csmlog.Warn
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
	// Rows names the group rows that listed this site. Dismissing such a row
	// covers these sites, not those that joined the group later.
	Rows []string `json:"rows,omitempty"`
}

type droppedSite struct {
	knownSite
	cause, remedy string
	// groups are the shared rows this site belongs to. They stand for it once
	// they are large enough, or always when a server is down.
	groups []string
	down   bool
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
	known := loadKnownSites(store)
	snap := siteRootsFrom(ctx, cfg)
	if ctx.Err() != nil || snap.unfinished() {
		markCheckIncomplete(ctx, siteDroppedCheck)
		return nil
	}

	current := servedSites(snap)
	dropped, present := compareSites(known, current, snap)
	dismissed := func(row string) bool {
		return store.Acknowledged(alert.Finding{Check: siteDroppedCheck, DedupKey: row})
	}
	dropped = slices.DeleteFunc(dropped, func(d droppedSite) bool {
		return dismissed(siteDroppedRow(d.Path)) || slices.ContainsFunc(d.Rows, dismissed)
	})
	findings, groups := droppedSiteFindings(dropped, snap.Problems())
	if ctx.Err() != nil {
		markCheckIncomplete(ctx, siteDroppedCheck)
		return nil
	}

	// A dismissal ends when its site is found again. One that still names a
	// group is stale: the sites it covered were left out above.
	rearm := slices.Clone(groups)
	for path := range current {
		rearm = append(rearm, siteDroppedRow(path))
	}
	for _, site := range present {
		rearm = append(rearm, siteDroppedRow(site.Path))
	}
	for i, row := range rearm {
		rearm[i] = alert.Finding{Check: siteDroppedCheck, DedupKey: row}.Key()
	}
	store.RearmDismissedFindings(rearm)

	kept := present
	for _, d := range dropped {
		d.Rows = slices.DeleteFunc(slices.Clone(d.groups), func(g string) bool { return !slices.Contains(groups, g) })
		kept = append(kept, d.knownSite)
	}
	storeKnownSites(store, known, kept, current)
	return findings
}

func siteDroppedRow(path string) string { return "site:" + path }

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
// dropped from discovery and those a scan still covers. A site whose declared
// path leads to another directory has moved and is in neither.
func compareSites(known []knownSite, current map[string]knownSite, snap SiteRoots) (dropped []droppedSite, present []knownSite) {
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
	refused := make(map[string]SiteIssue)
	for _, issue := range problems {
		path := EscapeSiteText(issue.Source.mapped)
		if _, seen := refused[path]; path != "" && !seen && !resolved[path] {
			refused[path] = issue
		}
	}

	for _, site := range known {
		if _, ok := current[site.Path]; ok {
			continue
		}
		d := droppedSite{knownSite: site}
		var issue *SiteIssue
		moved := false
		for _, path := range site.Declared {
			if i, ok := refused[path]; ok && issue == nil {
				issue = &i
			}
			moved = moved || resolved[path]
		}
		if moved && issue == nil && !roots[site.Path] {
			continue
		}
		if siteWithin(site.Path, roots) {
			site.Rows = nil
			present = append(present, site)
			continue
		}
		if issue != nil {
			d.cause = "The web server configuration still names this site, but CSM cannot use it: " + issue.Message() + "."
			d.remedy = issue.Remedy
			d.groups = []string{"owner:" + site.Owner}
			dropped = append(dropped, d)
			continue
		}
		for _, server := range site.Servers {
			if slices.Contains(snap.down, server) {
				d.down = true
				d.groups = append(d.groups, "server:"+string(server))
			}
		}
		switch {
		case d.down:
			// The row of each server gives the reason.
		case !snap.Complete:
			gap := hidingIssue(problems, site.Servers[0])
			d.cause = "CSM found no declaration for this site, but could not read everything: " + gap.Message() + "."
			d.remedy = gap.Remedy
			d.groups = []string{"owner:" + site.Owner}
			if gap.Source.Kind == "" && gap.Source.Family == site.Servers[0] {
				// Unread configuration can hide sites of every owner. A tenant
				// can cause the other gaps, and they must not merge owners.
				d.groups = []string{"server:" + string(site.Servers[0])}
			}
		default:
			d.cause = "No web server declaration leads to this directory any more."
			d.remedy = "If the site is still in use, restore its configuration or add the directory to account_roots."
			d.groups = []string{"owner:" + site.Owner}
		}
		dropped = append(dropped, d)
	}
	return dropped, present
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
// server: configuration it could not read, then any gap of that server, then
// the first one.
func hidingIssue(problems []SiteIssue, server platform.WebServer) SiteIssue {
	best, rank := problems[0], 0
	for _, issue := range problems {
		if issue.Severity != SiteIssueGap || issue.Source.Family != server {
			continue
		}
		if issue.Source.Kind == "" {
			return issue
		}
		if rank == 0 {
			best, rank = issue, 1
		}
	}
	return best
}

// droppedSiteFindings gives each dropped site a row of its own, or one row per
// server that is down and per group above the cap. It returns the group rows
// it used.
func droppedSiteFindings(dropped []droppedSite, problems []SiteIssue) (findings []alert.Finding, groups []string) {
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
				f := siteDroppedFinding("Site no longer scanned: "+d.Path, siteDroppedRow(d.Path), d.cause, d.remedy)
				f.FilePath = d.Path
				findings = append(findings, f)
			}
			continue
		}
		groups = append(groups, group)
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
		findings = append(findings, siteDroppedFinding(message, group, siteDroppedList(sites)...))
	}
	return findings, groups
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

func loadKnownSites(store *state.Store) []knownSite {
	raw, ok := store.GetRaw(siteDroppedStateKey)
	if !ok {
		return nil
	}
	var known []knownSite
	if err := json.Unmarshal([]byte(raw), &known); err != nil {
		siteDroppedWarn("the stored list of found sites cannot be read; this scan starts a new one", "err", err)
		return nil
	}
	return known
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
