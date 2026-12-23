package checks

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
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

const osMetadataStale = "last refreshed more than 7 days ago"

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
	query := func(ctx context.Context) ([]osUpdate, []string, error) {
		return dnfSecurityUpdates(ctx, info.OSVersion)
	}
	switch {
	case info.IsRHELFamily():
	case info.IsDebianFamily():
		query = aptSecurityUpdates
	default:
		markCheckSkipped(ctx, osUpdatesCheck)
		return nil
	}
	pending, gaps, err := query(ctx)
	if err != nil {
		// Earlier findings stay until a query succeeds.
		markCheckIncomplete(ctx, osUpdatesCheck)
		if ctx.Err() != nil {
			return nil
		}
		pending, gaps = nil, append(gaps, fmt.Sprintf("The package manager query failed: %v.", err))
	}
	var findings []alert.Finding
	if len(pending) > 0 {
		finding := osUpdatesFinding(pending)
		if len(gaps) > 0 {
			// A partial list at the same severity must not replace the last
			// complete list when the store merges by key.
			finding.DedupKey = "partial:" + finding.DedupKey
			finding.Details += "\nThis list is incomplete."
		}
		findings = append(findings, finding)
	}
	if len(gaps) > 0 {
		markCheckIncomplete(ctx, osUpdatesCheck)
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

// The description and error streams can contain authenticated URLs. Pass
// only validated package fields, repository IDs and exit codes to findings.
func queryLines(ctx context.Context, name string, args ...string) ([]string, error) {
	return packageLines(ctx, nil, name, args...)
}

func packageLines(ctx context.Context, root *rpmRoot, name string, args ...string) ([]string, error) {
	out, err := runPackageQuery(ctx, root, name, args...)
	if err != nil {
		return nil, queryError(name, err)
	}
	if len(out) > maxQueryOutput {
		return nil, errQuerySize
	}
	var lines []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if len(line) > 64<<10 || len(lines) >= 250000 {
			return nil, errQuerySize
		}
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

var (
	repoID         = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._:-]*$`)
	rpmName        = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._+-]*$`)
	packageVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+~:^-]*$`)
	debName        = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*(?::[a-z0-9][a-z0-9-]*)?$`)
	dnfRepoDir     = regexp.MustCompile(`^(.+)-[0-9a-f]{16}$`)
	dnfAdvisoryRow = regexp.MustCompile(`^\S+ +(\w+)/Sec\. +(\S+)-([^-\s]+-[^-\s]+)\.([^.\s-]+)$`)
)

func validDebPackage(s string) bool { return len(s) <= 255 && debName.MatchString(s) }
func validVersion(s string) bool    { return len(s) <= 255 && packageVersion.MatchString(s) }
func validRPMFields(name, version, arch string) bool {
	return len(name) <= 255 && len(arch) <= 32 && rpmName.MatchString(name) && rpmName.MatchString(arch) && validVersion(version)
}

type dnfRepo struct {
	path       string
	refreshed  time.Time
	advisories bool
}

// Ignore obsolete directories left behind by a URL change. Copy only
// enabled repositories, never the package payloads or shared solver caches.
func privateDNFCache(ctx context.Context, root *rpmRoot, cache string, enabled map[string]bool) (map[string]dnfRepo, error) {
	entries, err := osFS.ReadDir(dnfSystemCache)
	if err != nil {
		return nil, errors.New("no package metadata")
	}
	repos := map[string]dnfRepo{}
	for _, entry := range entries {
		match := dnfRepoDir.FindStringSubmatch(entry.Name())
		if !entry.IsDir() || match == nil || !enabled[match[1]] {
			continue
		}
		dir := filepath.Join(dnfSystemCache, entry.Name(), "repodata")
		if st, err := osFS.Lstat(dir); err != nil || !st.IsDir() {
			continue
		}
		index, err := osFS.Lstat(filepath.Join(dir, "repomd.xml"))
		if err == nil && index.Mode().IsRegular() && index.ModTime().After(repos[match[1]].refreshed) {
			repos[match[1]] = dnfRepo{path: entry.Name(), refreshed: index.ModTime()}
		}
	}
	for id, repo := range repos {
		src := filepath.Join(dnfSystemCache, repo.path, "repodata")
		dst := filepath.Join(cache, repo.path, "repodata")
		if err := root.copyDir(ctx, src, dst, false); err != nil {
			return nil, errors.New("cannot snapshot repository metadata")
		}
		repo.advisories = hasUpdateInfo(dst)
		repos[id] = repo
	}
	return repos, nil
}

// An old updateinfo file can remain next to an index that no longer
// publishes advisories. Require the current index to reference it.
func hasUpdateInfo(dir string) bool {
	var index struct {
		XMLName xml.Name `xml:"repomd"`
		Data    []struct {
			Type     string `xml:"type,attr"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		} `xml:"data"`
	}
	file, err := os.Open(filepath.Join(dir, "repomd.xml"))
	if err != nil {
		return false
	}
	defer file.Close()
	if xml.NewDecoder(io.LimitReader(file, 1<<20)).Decode(&index) != nil {
		return false
	}
	for _, data := range index.Data {
		if data.Type == "updateinfo" {
			name := filepath.Base(data.Location.Href)
			if data.Location.Href != "repodata/"+name {
				return false
			}
			st, err := os.Stat(filepath.Join(dir, name))
			return err == nil && st.Mode().IsRegular() && st.Size() > 0
		}
	}
	return false
}

func dnfSecurityUpdates(ctx context.Context, version string) ([]osUpdate, []string, error) {
	if _, err := cmdExec.LookPath("dnf"); err != nil {
		return nil, nil, errors.New("dnf is not available")
	}
	root, err := privateRPMRoot(ctx, osUpdatesCheck)
	if err != nil {
		return nil, nil, err
	}
	defer root.close()
	// An empty rpm database looks like a machine with no available updates.
	if _, err = packageLines(ctx, root, "rpm", "--root", root.path, "-q", "--quiet", "rpm"); err != nil {
		return nil, nil, err
	}
	cache := filepath.Join(root.path, "cache")
	if err = os.Mkdir(cache, 0700); err != nil {
		return nil, nil, errors.New("cannot prepare private package cache")
	}
	// DNF opens its logs even in quiet mode. Discard diagnostics at the
	// source, including when a process dies before cleanup.
	for _, name := range []string{"dnf.log", "dnf.librepo.log", "dnf.rpm.log", "hawkey.log"} {
		if err = os.Symlink(os.DevNull, filepath.Join(cache, name)); err != nil {
			return nil, nil, errors.New("cannot isolate dnf logs")
		}
	}
	dnf := func(args ...string) ([]string, error) {
		opts := []string{"-q", "-C", "--noplugins", "--installroot=" + root.path, "--setopt=cachedir=" + cache, "--setopt=logdir=" + cache, "--setopt=persistdir=" + root.path + "/persist", "--setopt=*.skip_if_unavailable=False"}
		// The private root has no os-release for modular repositories.
		if major, _, _ := strings.Cut(version, "."); major != "" && len(major) <= 2 && strings.Trim(major, "0123456789") == "" {
			opts = append(opts, "--setopt=module_platform_id=platform:el"+major)
		}
		return packageLines(ctx, root, "dnf", append(opts, args...)...)
	}
	lines, err := dnf("repolist", "--enabled")
	if err != nil {
		return nil, nil, err
	}
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "repo id") {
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
	repos, err := privateDNFCache(ctx, root, cache, enabled)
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
			gaps = append(gaps, fmt.Sprintf("The metadata of repository %s was %s.", id, osMetadataStale))
		}
	}
	slices.Sort(gaps)
	if len(repos) == 0 {
		return nil, gaps, errors.New("no repository metadata was downloaded")
	}
	advisories, err := dnf("updateinfo", "list", "--security", "--updates")
	if err != nil {
		return nil, gaps, err
	}
	ratings, versions := map[string]string{}, map[string]string{}
	for _, line := range advisories {
		row := dnfAdvisoryRow.FindStringSubmatch(line)
		if row == nil || !validRPMFields(row[2], row[3], row[4]) {
			return nil, gaps, errors.New("dnf printed an unknown advisory line")
		}
		name := row[2] + "." + row[4]
		ratings[name] = worseRating(ratings[name], row[1])
		if compareRPMVersion(row[3], versions[name]) > 0 {
			versions[name] = row[3]
		}
	}
	upgrades, err := dnf("repoquery", "--upgrades", "--latest-limit=1", "--qf", inventoryMark+"%{repoid} %{name} %{evr} %{arch}")
	if err != nil {
		return nil, gaps, err
	}
	unrated := map[string][]string{}
	for id, repo := range repos {
		if !repo.advisories {
			unrated[id] = nil
		}
	}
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
	return pending, append(gaps, unratedGaps(unrated)...), nil
}

func unratedGaps(byRepo map[string][]string) []string {
	var gaps []string
	for repo, names := range byRepo {
		msg := fmt.Sprintf("Repository %s does not say which updates fix vulnerabilities.", repo)
		if len(names) > 0 {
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
			msg += " Pending: " + list.String() + "."
		}
		gaps = append(gaps, msg)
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
		if status == "not-installed" || status == "config-files" {
			continue
		}
		if status != "installed" || !validDebPackage(name) {
			return nil, nil, errors.New("dpkg-query printed an unknown package line")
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
		if !source.distribution {
			if _, ok := unrated[source.host]; !ok {
				unrated[source.host] = nil
			}
		} else if source.security {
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
			gaps = append(gaps, "The security package lists were "+osMetadataStale+".")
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
