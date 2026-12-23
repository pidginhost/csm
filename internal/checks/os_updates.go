package checks

import (
	"context"
	"errors"
	"fmt"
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

// aptListsStamp is written by every refresh, also one that finds no change.
const aptListsStamp = "/var/lib/apt/lists/partial"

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
	query := dnfSecurityUpdates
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
		findings = append(findings, osUpdatesFinding(pending))
	}
	if len(gaps) > 0 {
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "os_security_updates_unknown",
			Message:  "CSM cannot tell whether all security updates of system packages are installed",
			Details:  strings.Join(gaps, "\n"),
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

func osUpdatesFinding(pending []osUpdate) alert.Finding {
	slices.SortFunc(pending, func(a, b osUpdate) int { return strings.Compare(a.name, b.name) })
	var worst string
	var list strings.Builder
	for _, update := range pending {
		worst = worseRating(worst, update.rating)
		fmt.Fprintf(&list, "%s %s", update.name, update.version)
		if update.rating != "" {
			fmt.Fprintf(&list, " (%s)", update.rating)
		}
		list.WriteByte('\n')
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
		Details:  list.String() + "\nInstall them with the package manager. CSM does not install updates.",
		// The list changes with every advisory; only a new worst rating is
		// worth another alert.
		DedupKey: "rating:" + worst,
	}
}

// queryLines returns the tool's non-empty output lines, untranslated. The
// error names the command only: the tool's own message can quote a repository
// address with a password in it.
func queryLines(ctx context.Context, name string, args ...string) ([]string, error) {
	out, err := cmdExec.RunContextStdout(ctx, "env", append([]string{"LC_ALL=C", name}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return slices.DeleteFunc(strings.Split(string(out), "\n"), func(line string) bool { return strings.TrimSpace(line) == "" }), nil
}

// dnfRepo is the downloaded metadata of one repository.
type dnfRepo struct {
	refreshed  time.Time
	advisories bool
}

var (
	dnfRepoDir     = regexp.MustCompile(`^(.+)-[0-9a-f]{16}$`)
	dnfAdvisoryRow = regexp.MustCompile(`^\S+ +(\w+)/Sec\. +(\S+)-([^-\s]+-[^-\s]+)\.([^.\s-]+)$`)
)

// privateDNFCache links the downloaded metadata into an own directory. dnf
// takes its metadata lock, and rebuilds outdated indexes, in the cache
// directory it is given, so a query never holds up a real transaction.
func privateDNFCache() (dir string, repos map[string]dnfRepo, err error) {
	entries, err := osFS.ReadDir(dnfSystemCache)
	if err != nil {
		return "", nil, fmt.Errorf("no package metadata: %w", err)
	}
	dir, err = os.MkdirTemp("", "csm-dnf-*")
	if err != nil {
		return "", nil, err
	}
	repos = map[string]dnfRepo{}
	for _, entry := range entries {
		name := entry.Name()
		source := filepath.Join(dnfSystemCache, name)
		if match := dnfRepoDir.FindStringSubmatch(name); match != nil {
			// A repository whose address changed leaves its old directory.
			if repo, ok := readDNFRepo(source); ok && repo.refreshed.After(repos[match[1]].refreshed) {
				repos[match[1]] = repo
			}
		} else if !strings.HasSuffix(name, ".solv") && !strings.HasSuffix(name, ".solvx") {
			continue
		}
		if err := os.Symlink(source, filepath.Join(dir, name)); err != nil {
			_ = os.RemoveAll(dir)
			return "", nil, err
		}
	}
	return dir, repos, nil
}

func readDNFRepo(dir string) (dnfRepo, bool) {
	repodata := filepath.Join(dir, "repodata")
	index, err := osFS.Stat(filepath.Join(repodata, "repomd.xml"))
	if err != nil {
		return dnfRepo{}, false
	}
	files, err := osFS.ReadDir(repodata)
	if err != nil {
		return dnfRepo{}, false
	}
	return dnfRepo{
		refreshed:  index.ModTime(),
		advisories: slices.ContainsFunc(files, func(f os.DirEntry) bool { return strings.Contains(f.Name(), "updateinfo") }),
	}, true
}

func dnfSecurityUpdates(ctx context.Context) ([]osUpdate, []string, error) {
	if _, err := cmdExec.LookPath("dnf"); err != nil {
		return nil, nil, errors.New("dnf is not available")
	}
	cache, repos, err := privateDNFCache()
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = os.RemoveAll(cache) }()
	if len(repos) == 0 {
		return nil, nil, errors.New("no repository metadata was downloaded")
	}
	// -C answers from the downloaded metadata and never opens a connection.
	dnf := func(args ...string) ([]string, error) {
		return queryLines(ctx, "dnf", append([]string{"-q", "-C", "--setopt=cachedir=" + cache, "--setopt=logdir=" + cache}, args...)...)
	}

	enabled, err := dnf("repolist", "--enabled")
	if err != nil {
		return nil, nil, err
	}
	if len(enabled) < 2 || !strings.HasPrefix(enabled[0], "repo id") {
		return nil, nil, errors.New("dnf lists no enabled repository")
	}
	var gaps []string
	for _, line := range enabled[1:] {
		id := strings.Fields(line)[0]
		repo, downloaded := repos[id]
		switch {
		case !downloaded:
			gaps = append(gaps, fmt.Sprintf("Repository %s is enabled, but its metadata was never downloaded.", id))
		case time.Since(repo.refreshed) > osMetadataMaxAge:
			gaps = append(gaps, fmt.Sprintf("The metadata of repository %s was %s.", id, osMetadataStale))
		}
	}
	advisories, err := dnf("updateinfo", "list", "--security", "--updates")
	if err != nil {
		return nil, gaps, err
	}
	// name.arch to the worst rating of the advisories it is missing.
	ratings, versions := map[string]string{}, map[string]string{}
	for _, line := range advisories {
		row := dnfAdvisoryRow.FindStringSubmatch(line)
		if row == nil {
			return nil, gaps, errors.New("dnf printed an unknown advisory line")
		}
		name := row[2] + "." + row[4]
		ratings[name] = worseRating(ratings[name], row[1])
		versions[name] = row[3]
	}
	upgrades, err := dnf("repoquery", "--upgrades", "--latest-limit=1", "--qf", inventoryMark+"%{repoid} %{name} %{evr} %{arch}")
	if err != nil {
		return nil, gaps, err
	}
	unrated := map[string][]string{}
	for _, line := range upgrades {
		entry, ok := strings.CutPrefix(line, inventoryMark)
		fields := strings.Fields(entry)
		if !ok || len(fields) != 4 {
			return nil, gaps, errors.New("dnf printed an unknown update line")
		}
		repo, name := fields[0], fields[1]+"."+fields[3]
		versions[name] = fields[2]
		if _, security := ratings[name]; !security && !repos[repo].advisories {
			unrated[repo] = append(unrated[repo], name)
		}
	}

	var pending []osUpdate
	for name, rating := range ratings {
		pending = append(pending, osUpdate{name, versions[name], rating})
	}
	return pending, append(gaps, unratedGaps(unrated)...), nil
}

// unratedGaps names the pending updates that a repository offers without
// saying whether they fix a vulnerability.
func unratedGaps(byRepo map[string][]string) []string {
	var gaps []string
	for repo, names := range byRepo {
		slices.Sort(names)
		gaps = append(gaps, fmt.Sprintf("Repository %s does not say which updates fix vulnerabilities. Pending: %s.", repo, strings.Join(names, ", ")))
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
	aptVersionRow = regexp.MustCompile(`^( \*\*\*|    ) (\S+) `)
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
		if !pkgNameRe.MatchString(name) {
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
		return queryLines(ctx, "apt-cache", append([]string{"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "policy"}, names...)...)
	}
	lines, err := policy()
	if err != nil {
		return nil, nil, err
	}
	sources := parseAPTSources(lines)
	if lines, err = policy(names...); err != nil {
		return nil, nil, err
	}
	pending, unrated, answered := parseAPTPolicy(lines, sources)
	if answered != len(names) {
		return nil, nil, fmt.Errorf("apt-cache described %d of %d installed packages", answered, len(names))
	}

	var gaps []string
	secured := false
	for _, source := range sources {
		secured = secured || source.security
	}
	if !secured {
		gaps = append(gaps, "No security repository is configured, or its package lists were not downloaded.")
	}
	switch refreshed, err := osFS.Stat(aptListsStamp); {
	case errors.Is(err, os.ErrNotExist):
		gaps = append(gaps, "The package lists have never been downloaded.")
	case err != nil:
		return nil, nil, err
	case time.Since(refreshed.ModTime()) > osMetadataMaxAge:
		gaps = append(gaps, "The package lists were "+osMetadataStale+".")
	}
	return pending, append(gaps, unratedGaps(unrated)...), nil
}

// parseAPTSources reads "apt-cache policy" without arguments. The keys are the
// index descriptions that the version tables repeat.
func parseAPTSources(lines []string) map[string]aptSource {
	sources := map[string]aptSource{}
	index := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if host, ok := strings.CutPrefix(trimmed, "origin "); ok && index != "" {
			source := sources[index]
			source.host = host
			sources[index] = source
		} else if release, ok := strings.CutPrefix(trimmed, "release "); ok && index != "" {
			source := sources[index]
			for _, field := range strings.Split(release, ",") {
				key, value, _ := strings.Cut(field, "=")
				switch key {
				case "o":
					source.distribution = strings.HasPrefix(value, "Debian") || strings.HasPrefix(value, "Ubuntu")
				case "a", "n":
					source.security = source.security || strings.HasSuffix(value, "-security")
				}
			}
			sources[index] = source
		} else if row := aptSourceRow.FindStringSubmatch(line); row != nil {
			index = row[1]
		} else {
			index = ""
		}
	}
	return sources
}

// parseAPTPolicy reads the version tables of "apt-cache policy <packages>".
// A table lists versions from new to old, so every row from the candidate
// down to the installed version is missing from the host. The candidate alone
// is not enough: a later plain update can sit on top of a security release.
func parseAPTPolicy(lines []string, sources map[string]aptSource) (pending []osUpdate, unrated map[string][]string, answered int) {
	unrated = map[string][]string{}
	var name, candidate, foreign string
	var missing, security bool
	finish := func() {
		switch {
		case name == "": // rows before the first package belong to none
		case security:
			pending = append(pending, osUpdate{name: name, version: candidate})
		case foreign != "":
			unrated[foreign] = append(unrated[foreign], name)
		}
		foreign, missing, security = "", false, false
	}
	installedRow := false
	for _, line := range lines {
		if !strings.HasPrefix(line, " ") {
			finish()
			name, installedRow = strings.TrimSuffix(line, ":"), false
			answered++
			continue
		}
		if value, ok := strings.CutPrefix(line, "  Candidate: "); ok {
			candidate = value
			continue
		}
		if row := aptVersionRow.FindStringSubmatch(line); row != nil {
			installedRow = installedRow || row[1] == " ***"
			missing = !installedRow && (missing || row[2] == candidate)
			continue
		}
		if row := aptSourceRow.FindStringSubmatch(line); row != nil && missing {
			source := sources[row[1]]
			security = security || source.security
			if !source.distribution {
				foreign = source.host
				if foreign == "" {
					foreign = "without a name"
				}
			}
		}
	}
	finish()
	return pending, unrated, answered
}
