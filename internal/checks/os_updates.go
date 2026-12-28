package checks

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

const osUpdatesCheck = "os_security_updates"

// osMetadataMaxAge is generous: both package families refresh daily by
// default, and a short outage of a mirror is not worth a finding.
const osMetadataMaxAge = 7 * 24 * time.Hour

// dnfAllowOmission makes dnf leave out repositories it cannot load.
const dnfAllowOmission = "--setopt=*.skip_if_unavailable=True"

// errOmittedRepository comes with the updates of the repositories dnf could
// load. It is no reason to drop an earlier finding.
var errOmittedRepository = errors.New("dnf left out a repository")

const osMetadataStale = "more than 7 days old"

var dnfSystemCache = "/var/cache/dnf"

// osUpdate is an installed package with a security update waiting for it.
// rating is empty when the repository gives none.
type osUpdate struct{ name, version, rating string }

// CheckOSUpdates reports installed system packages with a pending security
// update. It installs nothing.
func CheckOSUpdates(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	return checkOSUpdates(ctx, platform.Detect())
}

func checkOSUpdates(ctx context.Context, info platform.Info) []alert.Finding {
	var pending []osUpdate
	var gaps []string
	var err error
	switch info.PackageManager() {
	case platform.ManagerDNF:
		pending, gaps, err = dnfSecurityUpdates(ctx, dnfSystemCache, false)
	case platform.ManagerDNF5:
		pending, gaps, err = dnfSecurityUpdates(ctx, "/var/cache/libdnf5", true)
	case platform.ManagerAPT:
		pending, gaps, err = aptSecurityUpdates(ctx)
	default:
		markCheckSkipped(ctx, osUpdatesCheck)
		return nil
	}
	if err != nil {
		// Earlier findings stay until a query succeeds.
		markCheckIncomplete(ctx, osUpdatesCheck)
		if ctx.Err() != nil {
			return nil
		}
		if !errors.Is(err, errOmittedRepository) {
			pending, gaps = nil, append(gaps, fmt.Sprintf("The package manager query failed: %v.", err))
		}
	}
	var findings []alert.Finding
	if len(pending) > 0 {
		findings = append(findings, osUpdatesFinding(pending))
	}
	if len(gaps) > 0 {
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "os_security_updates_unknown",
			Message:  "CSM cannot tell whether all security updates of system packages are installed",
			Details:  updateDetails(gaps),
			DedupKey: "host",
		})
	}
	return findings
}

// osUpdateRatings lists the ratings from worst to best.
var osUpdateRatings = []string{"Critical", "Important", "Moderate", "Low"}

func worseRating(a, b string) string {
	for _, rating := range osUpdateRatings {
		if a == rating || b == rating {
			return rating
		}
	}
	return ""
}

func updateDetails(lines []string) string {
	var b strings.Builder
	for i, line := range lines {
		if b.Len()+len(line) > 15<<10 {
			fmt.Fprintf(&b, "... %d more entries", len(lines)-i)
			break
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func osUpdatesFinding(pending []osUpdate) alert.Finding {
	slices.SortFunc(pending, func(a, b osUpdate) int { return strings.Compare(a.name, b.name) })
	var worst string
	var list []string
	for _, update := range pending {
		worst = worseRating(worst, update.rating)
		line := update.name + " " + update.version
		if update.rating != "" {
			line += " (" + update.rating + ")"
		}
		list = append(list, line)
	}
	message := fmt.Sprintf("%d installed packages have pending security updates", len(pending))
	if len(pending) == 1 {
		message = "1 installed package has a pending security update"
	}
	severity := alert.Warning
	if worst != "" {
		message += ", highest severity " + worst
	}
	if worst == "Critical" || worst == "Important" {
		severity = alert.High
	}
	return alert.Finding{
		Severity: severity,
		Check:    osUpdatesCheck,
		Message:  message,
		Details:  updateDetails(list) + "\n\nInstall them with the package manager. CSM does not install updates.",
		// The list changes with every advisory; only a new worst rating is
		// worth another alert.
		DedupKey: "rating:" + worst,
	}
}

var (
	repoID         = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._:-]*$`)
	rpmName        = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._+-]*$`)
	packageVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+~:^-]*$`)
	debName        = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*(?::[a-z0-9][a-z0-9-]*)?$`)
	dnfRepoDir     = regexp.MustCompile(`^(.+)-[0-9a-f]{16}$`)
	dnfSolverFile  = regexp.MustCompile(`^(.+)(?:\.solv|-[a-zA-Z0-9_]+\.solvx)$`)
	dnfAdvisoryRow = regexp.MustCompile(`^\S+ +(\w+)/Sec\. +(\S+)$`)
	dnfNEVRA       = regexp.MustCompile(`^(\S+)-([^-\s]+-[^-\s]+)\.([^.\s-]+)$`)
)

func validDebPackage(s string) bool { return len(s) <= 255 && debName.MatchString(s) }
func validVersion(s string) bool    { return len(s) <= 255 && packageVersion.MatchString(s) }
func validRPMFields(name, version, arch string) bool {
	return len(name) <= 255 && len(arch) <= 32 && rpmName.MatchString(name) && rpmName.MatchString(arch) && validVersion(version)
}

// dnfRepo is the downloaded metadata of one repository.
type dnfRepo struct {
	name       string
	index      os.FileInfo
	refreshed  time.Time
	advisories bool
	indexErr   error
}

// Keep dnf's locks, logs and rebuilt indexes private. Only link metadata
// for enabled repositories. The system cache also holds obsolete entries.
func privateDNFCache(ctx context.Context, root, dir string, enabled map[string]bool, dnf5 bool) (map[string]dnfRepo, error) {
	entries, err := osFS.ReadDir(root)
	if err != nil {
		return nil, errors.New("no package metadata")
	}
	repos := map[string]dnfRepo{}
	var links []string
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if match := dnfSolverFile.FindStringSubmatch(name); !dnf5 && match != nil && enabled[match[1]] {
			if !entry.Type().IsRegular() {
				return nil, errors.New("invalid repository index")
			}
			links = append(links, name)
			continue
		}
		match := dnfRepoDir.FindStringSubmatch(name)
		if match == nil || !enabled[match[1]] {
			continue
		}
		id := match[1]
		if !entry.IsDir() {
			return nil, errors.New("invalid repository directory")
		}
		index, err := dnfRepoIndex(root, name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cannot read metadata for repository %s", id)
		}
		// An address change leaves an obsolete directory. An unchanged
		// active repository can have an older repomd.xml but a newer
		// primary file. Only errors in the last refreshed copy count.
		repo := dnfRepo{name: name, index: index}
		repo.advisories, repo.refreshed, repo.indexErr = readRepoIndex(filepath.Join(root, name, "repodata"))
		if index.ModTime().After(repo.refreshed) {
			repo.refreshed = index.ModTime()
		}
		if old, ok := repos[id]; !ok || repo.refreshed.After(old.refreshed) {
			repos[id] = repo
		}
	}
	for id, repo := range repos {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if repo.indexErr != nil {
			return nil, fmt.Errorf("cannot read metadata for repository %s", id)
		}
		if dnf5 {
			// DNF5 builds solv/ inside each repository. Keep the directory
			// private and share only the downloaded metadata.
			if err := os.Mkdir(filepath.Join(dir, repo.name), 0700); err != nil {
				return nil, errors.New("cannot prepare private repository directory")
			}
			links = append(links, filepath.Join(repo.name, "repodata"))
		} else {
			links = append(links, repo.name)
		}
	}
	for _, name := range links {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := os.Symlink(filepath.Join(root, name), filepath.Join(dir, name)); err != nil {
			return nil, errors.New("cannot link repository metadata")
		}
	}
	return repos, nil
}

func dnfRepoIndex(root, name string) (os.FileInfo, error) {
	repodata := filepath.Join(root, name, "repodata")
	info, err := osFS.Lstat(repodata)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errNonRegularFile
	}
	index, err := osFS.Lstat(filepath.Join(repodata, "repomd.xml"))
	if err != nil {
		return nil, err
	}
	if !index.Mode().IsRegular() {
		return nil, errNonRegularFile
	}
	return index, nil
}

// readRepoIndex reports whether the repository publishes advisories and when
// dnf last confirmed its metadata. An old updateinfo file can remain next to
// an index that no longer lists it, so the current index must reference it.
func readRepoIndex(dir string) (advisories bool, refreshed time.Time, err error) {
	var index struct {
		XMLName xml.Name `xml:"repomd"`
		Data    []struct {
			Type     string `xml:"type,attr"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		} `xml:"data"`
	}
	raw, truncated, err := readRegularFileHead(filepath.Join(dir, "repomd.xml"), 1<<20)
	if err != nil || truncated || xml.Unmarshal(raw, &index) != nil {
		return false, time.Time{}, errors.New("invalid repository metadata")
	}
	var advisoryListed, invalidAdvisory bool
	for _, data := range index.Data {
		primary := data.Type == "primary" || data.Type == "primary_zck"
		if !primary && data.Type != "updateinfo" && data.Type != "updateinfo_zck" {
			continue
		}
		name := filepath.Base(data.Location.Href)
		if data.Location.Href != "repodata/"+name || name == "." || name == ".." || name == "repomd.xml" {
			if !primary {
				invalidAdvisory = true
			}
			continue
		}
		st, statErr := osFS.Lstat(filepath.Join(dir, name))
		usable := statErr == nil && st.Mode().IsRegular() && st.Size() > 0
		if primary {
			// dnf checks this file itself and leaves out a repository it
			// cannot load. An error here would hide the updates of all others.
			if usable && st.ModTime().After(refreshed) {
				refreshed = st.ModTime()
			}
			continue
		}
		// Fedora advertises both zstd and zchunk but may cache only one.
		advisoryListed = true
		if usable {
			advisories = true
		} else if !errors.Is(statErr, os.ErrNotExist) {
			invalidAdvisory = true
		}
	}
	if invalidAdvisory || advisoryListed && !advisories {
		return false, refreshed, errors.New("missing or invalid advisory metadata")
	}
	return advisories, refreshed, nil
}

func dnfSecurityUpdates(ctx context.Context, root string, dnf5 bool) ([]osUpdate, []string, error) {
	if _, err := cmdExec.LookPath("dnf"); err != nil {
		return nil, nil, errors.New("dnf is not available")
	}
	// An empty rpm database looks like a machine with no available updates.
	rpm, err := queryLines(ctx, "rpm", "-q", "--qf", `%{NAME}\n`, "rpm")
	if err != nil {
		return nil, nil, err
	}
	if !slices.Contains(rpm, "rpm") {
		return nil, nil, errors.New("rpm does not list its own package")
	}
	cache, err := os.MkdirTemp("", "csm-dnf-*")
	if err != nil {
		return nil, nil, errors.New("cannot prepare private package cache")
	}
	defer func() { _ = os.RemoveAll(cache) }()
	// -C answers from the downloaded metadata and never opens a connection.
	// Plugins stay on: some vendors publish their repositories through one.
	dnf := func(args ...string) ([]string, error) {
		opts := []string{"-q", "-C", "--setopt=cachedir=" + cache, "--setopt=logdir=" + cache}
		if dnf5 {
			opts = append(opts, "--setopt=system_cachedir="+cache, "--setopt=persistdir="+cache)
		}
		return queryLines(ctx, "dnf", append(opts, args...)...)
	}
	lines, err := dnf("repolist", "--enabled")
	if err != nil {
		return nil, nil, err
	}
	if len(lines) < 2 || !slices.Equal(strings.Fields(lines[0]), []string{"repo", "id", "repo", "name"}) {
		return nil, nil, errors.New("dnf lists no enabled repository")
	}
	enabled := map[string]bool{}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		id := fields[0]
		if len(fields) < 2 || len(id) > 200 || !repoID.MatchString(id) || enabled[id] {
			return nil, nil, errors.New("dnf printed an invalid repository list")
		}
		enabled[id] = true
	}
	repos, err := privateDNFCache(ctx, root, cache, enabled, dnf5)
	if err != nil {
		return nil, nil, err
	}
	var gaps []string
	for id := range enabled {
		repo, downloaded := repos[id]
		switch {
		case !downloaded:
			gaps = append(gaps, fmt.Sprintf("Repository %s is enabled, but its metadata was never downloaded.", id))
		case time.Since(repo.refreshed) > osMetadataMaxAge:
			gaps = append(gaps, fmt.Sprintf("The metadata of repository %s is %s.", id, osMetadataStale))
		}
	}
	slices.Sort(gaps)
	if len(repos) == 0 {
		return nil, gaps, errors.New("no repository metadata was downloaded")
	}
	// dnf may leave out only the repositories already named as a gap. Should
	// another one be damaged, still list the updates of the rest.
	var strict []string
	for id := range enabled {
		_, downloaded := repos[id]
		strict = append(strict, fmt.Sprintf("--setopt=%s.skip_if_unavailable=%t", id, !downloaded))
	}
	slices.Sort(strict)
	var omitted error
	query := func(args ...string) ([]string, error) {
		out, queryErr := dnf(append(slices.Clone(strict), args...)...)
		if !errors.Is(queryErr, errQueryStatus) {
			return out, queryErr
		}
		out, queryErr = dnf(append([]string{dnfAllowOmission}, args...)...)
		if queryErr == nil && omitted == nil {
			omitted = errOmittedRepository
			gaps = append(gaps, "dnf left out a repository whose metadata it cannot load.")
		}
		return out, queryErr
	}
	advisoryArgs := []string{"updateinfo", "list", "--security", "--updates"}
	format := inventoryMark + "%{repoid} %{name} %{evr} %{arch}"
	if dnf5 {
		advisoryArgs = []string{"advisory", "list", "--security", "--updates", "--json"}
		format += `\n`
	}
	advisories, err := query(advisoryArgs...)
	if err != nil {
		return nil, gaps, err
	}
	ratings, versions, err := advisoryVersions(advisories, dnf5)
	if err != nil {
		return nil, gaps, err
	}
	upgrades, err := query("repoquery", "--upgrades", "--latest-limit=1", "--qf", format)
	if err != nil {
		return nil, gaps, err
	}
	// A concurrent refresh can replace the linked metadata between the
	// two queries. A mixed answer must not clear an earlier warning.
	for id, repo := range repos {
		current, err := dnfRepoIndex(root, repo.name)
		if err != nil || !sameFileSnapshot(repo.index, current) {
			return nil, gaps, fmt.Errorf("metadata changed for repository %s", id)
		}
	}
	unrated := map[string][]string{}
	for _, line := range upgrades {
		entry, ok := strings.CutPrefix(line, inventoryMark)
		fields := strings.Fields(entry)
		if !ok || len(fields) != 4 || !enabled[fields[0]] || !validRPMFields(fields[1], fields[2], fields[3]) {
			return nil, gaps, errors.New("dnf printed an unknown update line")
		}
		repo, name := fields[0], fields[1]+"."+fields[3]
		if _, security := ratings[name]; security {
			if compareRPMVersion(fields[2], versions[name]) > 0 {
				versions[name] = fields[2]
			}
		} else if !repos[repo].advisories {
			unrated[repo] = append(unrated[repo], name)
		}
	}
	var pending []osUpdate
	for name, rating := range ratings {
		pending = append(pending, osUpdate{name, versions[name], rating})
	}
	return pending, append(gaps, unratedGaps(unrated)...), omitted
}

func advisoryVersions(lines []string, dnf5 bool) (map[string]string, map[string]string, error) {
	type advisory struct {
		Type     string `json:"type"`
		Severity string `json:"severity"`
		NEVRA    string `json:"nevra"`
	}
	var entries []advisory
	if dnf5 {
		if err := json.Unmarshal([]byte(strings.Join(lines, "\n")), &entries); err != nil || entries == nil {
			return nil, nil, errors.New("dnf5 printed invalid advisory data")
		}
	} else {
		for _, line := range lines {
			row := dnfAdvisoryRow.FindStringSubmatch(line)
			if row == nil {
				return nil, nil, errors.New("dnf printed an unknown advisory line")
			}
			entries = append(entries, advisory{Type: "security", Severity: row[1], NEVRA: row[2]})
		}
	}
	ratings, versions := map[string]string{}, map[string]string{}
	for _, entry := range entries {
		row := dnfNEVRA.FindStringSubmatch(entry.NEVRA)
		if entry.Type != "security" || row == nil || !validRPMFields(row[1], row[2], row[3]) {
			return nil, nil, errors.New("dnf printed an unknown advisory line")
		}
		name := row[1] + "." + row[3]
		ratings[name] = worseRating(ratings[name], entry.Severity)
		if versions[name] == "" || compareRPMVersion(row[2], versions[name]) > 0 {
			versions[name] = row[2]
		}
	}
	return ratings, versions, nil
}

// unratedGaps names the pending updates that a repository offers without
// saying whether they fix a vulnerability.
func unratedGaps(byRepo map[string][]string) []string {
	var gaps []string
	for repo, names := range byRepo {
		slices.Sort(names)
		var list strings.Builder
		for i, name := range names {
			if i > 0 {
				list.WriteString(", ")
			}
			if list.Len()+len(name) > 4096 {
				fmt.Fprintf(&list, "... %d more", len(names)-i)
				break
			}
			list.WriteString(name)
		}
		gaps = append(gaps, fmt.Sprintf("Repository %s does not say which updates fix vulnerabilities. Pending: %s.", repo, list.String()))
	}
	slices.Sort(gaps)
	return gaps
}

// aptSource is one package index apt knows. host is the server it came from.
type aptSource struct {
	host                   string
	security, distribution bool
}

var (
	aptVersionRow = regexp.MustCompile(`^( \*\*\*|    ) (\S+) -?\d+(?: .*)?$`)
	aptSourceRow  = regexp.MustCompile(`^ *-?\d+ (\S.*)$`)
)

func aptSecurityUpdates(ctx context.Context) ([]osUpdate, []string, error) {
	installed, err := queryLines(ctx, "dpkg-query", "-W", "-f", `${db:Status-Status} ${binary:Package}\n`)
	if err != nil {
		return nil, nil, err
	}
	var names []string
	for _, line := range installed {
		status, name, _ := strings.Cut(line, " ")
		if !validDebPackage(name) {
			return nil, nil, errors.New("dpkg-query printed an unknown package line")
		}
		switch status {
		case "not-installed", "config-files":
			continue
		case "installed", "unpacked", "half-installed", "half-configured", "triggers-awaited", "triggers-pending":
		default:
			return nil, nil, errors.New("dpkg-query printed an unknown package status")
		}
		names = append(names, name)
	}
	// An absent status file reads as a host with no packages.
	if !slices.Contains(names, "dpkg") {
		return nil, nil, errors.New("dpkg-query does not list dpkg itself")
	}
	// apt-cache takes no lock. Without its cache files it writes nothing.
	policy := func(names ...string) ([]string, error) {
		return queryLines(ctx, "apt-cache", append([]string{"-o", "Debug::NoLocking=1", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "policy"}, names...)...)
	}
	lines, err := policy()
	if err != nil {
		return nil, nil, err
	}
	sources := parseAPTSources(lines)
	if lines, err = policy(names...); err != nil {
		return nil, nil, err
	}
	pending, unrated, answered := parseAPTPolicy(lines, sources, names...)
	if answered != len(names) {
		return nil, nil, fmt.Errorf("apt-cache described %d of %d installed packages", answered, len(names))
	}
	// A partial/ mtime also advances on an unsuccessful refresh. Check each
	// security archive's downloaded release independently of that timestamp.
	var gaps []string
	stamps := map[string]bool{}
	for index, source := range sources {
		if index == "/var/lib/dpkg/status" {
			continue
		}
		if source.distribution && source.security {
			stamps[aptReleasePath(index)] = true
		}
	}
	if len(stamps) == 0 {
		gaps = append(gaps, "No security repository is configured, or its package lists were not downloaded.")
	}
	for path := range stamps {
		if path == "" {
			gaps = append(gaps, "The security archive could not be identified.")
			break
		}
		st, err := osFS.Stat(path + "InRelease")
		if errors.Is(err, os.ErrNotExist) {
			st, err = osFS.Stat(path + "Release")
		}
		if err != nil {
			gaps = append(gaps, "The security package lists have never been downloaded or are unreadable.")
			break
		}
		if time.Since(st.ModTime()) > osMetadataMaxAge {
			gaps = append(gaps, "The security package lists are "+osMetadataStale+".")
			break
		}
	}
	return pending, append(gaps, unratedGaps(unrated)...), nil
}

func aptReleasePath(index string) string {
	fields := strings.Fields(index)
	if len(fields) < 2 {
		return ""
	}
	u, err := url.Parse(fields[0])
	if err != nil || u.Host == "" {
		return ""
	}
	suite, _, _ := strings.Cut(fields[1], "/")
	if !repoID.MatchString(suite) {
		return ""
	}
	// APT encodes a literal underscore before replacing path separators.
	prefix := strings.TrimSuffix(u.Host+u.EscapedPath(), "/") + "/dists/" + suite
	return "/var/lib/apt/lists/" + strings.ReplaceAll(strings.ReplaceAll(prefix, "_", "%5f"), "/", "_") + "_"
}

// parseAPTSources keys archives by the descriptions repeated in policy
// tables. These keys may contain userinfo and must never be displayed.
func parseAPTSources(lines []string) map[string]aptSource {
	sources := map[string]aptSource{}
	index := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if host, ok := strings.CutPrefix(trimmed, "origin "); ok && index != "" {
			source := sources[index]
			if len(host) <= 253 && repoID.MatchString(host) {
				source.host = host
			}
			sources[index] = source
		} else if release, ok := strings.CutPrefix(trimmed, "release "); ok && index != "" {
			source := sources[index]
			for _, field := range strings.Split(release, ",") {
				key, value, _ := strings.Cut(field, "=")
				switch key {
				case "o":
					source.distribution = value == "Debian" || value == "Ubuntu" || value == "UbuntuESMApps" || value == "UbuntuESM"
				case "a", "n":
					source.security = source.security || strings.HasSuffix(value, "-security")
				}
			}
			sources[index] = source
		} else if row := aptSourceRow.FindStringSubmatch(line); row != nil {
			index = row[1]
			sources[index] = aptSource{host: "without a name"}
		} else {
			index = ""
		}
	}
	return sources
}

// Only count complete tables. APT omits the native architecture qualifier
// even when dpkg-query includes it in a multiarch package name.
func parseAPTPolicy(lines []string, sources map[string]aptSource, expected ...string) (pending []osUpdate, unrated map[string][]string, answered int) {
	unrated = map[string][]string{}
	wanted := map[string]bool{}
	byName := map[string]int{}
	for _, name := range expected {
		wanted[name] = true
		base, _, _ := strings.Cut(name, ":")
		byName[base]++
	}
	seen := map[string]bool{}
	for len(lines) > 0 {
		end := 1
		for end < len(lines) && strings.HasPrefix(lines[end], " ") {
			end++
		}
		table := lines[:end]
		lines = lines[end:]
		name, ok := strings.CutSuffix(table[0], ":")
		if !ok || !validDebPackage(name) || seen[name] || len(table) < 6 {
			return nil, nil, 0
		}
		seen[name] = true
		if len(expected) > 0 {
			base, _, qualified := strings.Cut(name, ":")
			if byName[base] == 0 || qualified && !wanted[name] {
				return nil, nil, 0
			}
			byName[base]--
		}
		installed, iok := strings.CutPrefix(table[1], "  Installed: ")
		candidate, cok := strings.CutPrefix(table[2], "  Candidate: ")
		if !iok || !cok || !validVersion(installed) || !validVersion(candidate) || table[3] != "  Version table:" {
			return nil, nil, 0
		}
		security, foreign, ok := aptMissingVersions(table[4:], sources, installed, candidate)
		if !ok {
			return nil, nil, 0
		}
		if security {
			pending = append(pending, osUpdate{name: name, version: candidate})
		} else if foreign != "" {
			unrated[foreign] = append(unrated[foreign], name)
		}
		answered++
	}
	return pending, unrated, answered
}

// Tables are newest first. Include security releases superseded by a
// plain candidate, but never a pinned-away higher version or downgrade.
func aptMissingVersions(lines []string, sources map[string]aptSource, installed, candidate string) (security bool, foreign string, ok bool) {
	var seenInstalled, seenCandidate, seenStatus bool
	for len(lines) > 0 {
		row := aptVersionRow.FindStringSubmatch(lines[0])
		if row == nil || !validVersion(row[2]) {
			return false, "", false
		}
		current := row[1] == " ***"
		if current != (row[2] == installed) || current && seenInstalled {
			return false, "", false
		}
		seenInstalled = seenInstalled || current
		seenCandidate = seenCandidate || row[2] == candidate
		lines = lines[1:]
		count := 0
		for len(lines) > 0 {
			if aptVersionRow.MatchString(lines[0]) {
				break
			}
			sourceRow := aptSourceRow.FindStringSubmatch(lines[0])
			if sourceRow == nil {
				break
			}
			count++
			lines = lines[1:]
			if sourceRow[1] == "/var/lib/dpkg/status" {
				if !current {
					return false, "", false
				}
				seenStatus = true
				continue
			}
			source, known := sources[sourceRow[1]]
			if !known {
				return false, "", false
			}
			if seenCandidate && !seenInstalled {
				security = security || source.security && source.distribution
				if !source.distribution {
					foreign = source.host
				}
			}
		}
		if count == 0 {
			return false, "", false
		}
	}
	return security, foreign, seenInstalled && seenStatus && seenCandidate
}
