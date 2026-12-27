package checks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"golang.org/x/sys/unix"
)

const (
	// LiteSpeed's PHP shows only the end of a long script path in its process
	// title. Some builds keep 44 bytes, some 45.
	lsphpTitlePath = 44
	// lsphpTitleNames bounds the search of a working directory for what the
	// title cut off.
	lsphpTitleNames = 100_000
	// lsphpSearchBytes bounds what all searches below the sites and temporary
	// directories read for one user in a scan. Every name counts with its whole
	// path, because an account chooses how long that is.
	lsphpSearchBytes = 32 << 20
)

// phpScriptPlaces holds the parts of a path that count wherever they are. The
// path of a script ends in what its title shows, so a title that shows one
// counts too, whatever file it leads to.
var phpScriptPlaces = []string{"/wp-content/uploads/", "/tmp/", "/dev/shm/", "/.config/"}

// phpScriptRisk is a script that runs from a place PHP should not run from.
type phpScriptRisk struct {
	severity alert.Severity
	place    string
	path     string // Empty when the title does not tell the whole path.
}

// phpScripts judges where the scripts of PHP workers are. It lists the sites
// of the host once, and only when a script needs them.
type phpScripts struct {
	ctx context.Context
	// sites holds every place where a site can be. known reports that no
	// other place can hold one.
	sites    func() (sites *DocrootIndex, known bool)
	searches []*phpSearch
	left     map[string]int // Of lsphpSearchBytes, by user.
}

func newPHPScripts(ctx context.Context, cfg *config.Config) *phpScripts {
	return &phpScripts{ctx: ctx, left: make(map[string]int), sites: sync.OnceValues(func() (*DocrootIndex, bool) {
		list := panelScriptSites
		if platform.Detect().Panel == platform.PanelNone {
			list = plainScriptSites
		}
		paths, known := list(ctx, cfg)
		return NewDocrootIndex(paths), known
	})}
}

func panelScriptSites(_ context.Context, cfg *config.Config) (paths []string, known bool) {
	roots, unread, complete := configuredDocrootSet(cfg)
	paths = unread
	for _, root := range roots {
		paths = append(paths, root.path)
	}
	for _, path := range paths {
		home, target := homeAccountRoot(path), followScriptPath(path)
		if home == "" || !linkedScriptSite(home, target) {
			continue
		}
		owner, err := osFS.Stat(home)
		info, targetErr := osFS.Stat(target)
		if err != nil || targetErr != nil {
			continue
		}
		// Another account's directory is no site of this one.
		uid, _, err := ownerFromInfo(owner)
		targetUID, _, targetErr := ownerFromInfo(info)
		if err == nil && targetErr == nil && uid == targetUID {
			paths = append(paths, target)
		}
	}
	// Only cPanel lists every site. account_roots can name some of them.
	return paths, complete && platform.Detect().IsCPanel()
}

// plainScriptSites lists the sites the web servers declare. An account can
// make its own site unusable. Its declared path still says where that site is,
// so only a problem without one leaves other places in doubt.
func plainScriptSites(ctx context.Context, cfg *config.Config) (paths []string, known bool) {
	found := siteRootsFrom(ctx, cfg)
	accounts, err := siteAccounts()
	homes := make(map[uint32]string, len(accounts))
	for _, account := range accounts {
		homes[account.UID] = account.Home
	}
	known = err == nil
	for _, root := range found.Roots {
		for _, src := range root.Sources {
			paths = append(paths, src.mapped, src.Path)
			// Root can put a site anywhere, an account cannot.
			home := homes[src.chooser]
			if src.chooser == 0 || src.chooser == root.UID && home != "" && linkedScriptSite(home, root.Path) {
				paths = append(paths, root.Path)
			}
		}
	}
	for _, place := range found.boundaries {
		if place.uid == 0 {
			paths = append(paths, place.path)
		}
	}
	for _, issue := range found.Issues {
		paths = append(append(paths, issue.Source.mapped), issue.Source.folders...)
		// Every other problem of account_roots has a boundary.
		located := issue.Source.mapped != "" || issue.Source.Kind == "account_roots" && issue.Remedy != remedySitePattern
		known = known && (located || issue.Severity != SiteIssueGap)
	}
	return paths, known
}

// linkedScriptSite reports whether a site of the account with this home can be
// at target, where the account's own link leads. The link must not turn the
// home, what is above it, or a directory that is judged here into a site.
func linkedScriptSite(home, target string) bool {
	judged := func(place string) bool { return strings.Contains(target+"/", place) }
	if isPathWithinOrEqual(followScriptPath(home), target) || slices.ContainsFunc(phpScriptPlaces, judged) {
		return false
	}
	// A home can have a second path, such as in a jailed shell.
	info, err := osFS.Stat(home)
	targetInfo, targetErr := osFS.Stat(target)
	return err == nil && targetErr == nil && !os.SameFile(info, targetInfo)
}

// judge returns the highest risk of the scripts a command line names, or nil
// when all are in an ordinary place. Only a Critical risk is evidence enough
// to stop the process.
func (p *phpScripts) judge(pid string, cmdline []byte) *phpScriptRisk {
	var worst *phpScriptRisk
	for _, script := range phpProcessScripts(p.ctx, pid, cmdline) {
		if risk := p.judgeScript(pid, script); risk != nil && (worst == nil || risk.severity > worst.severity) {
			worst = risk
		}
	}
	return worst
}

func (p *phpScripts) judgeScript(pid string, script phpScript) *phpScriptRisk {
	if script.name == "" {
		return nil
	}
	user, path := getProcessUID(pid), script.path(p.ctx, pid)
	if path == "" {
		path = p.pathBelowSite(user, script)
		if temp := p.pathBelowTemp(pid, user, script); temp != "" {
			if held, sure := p.siteHolds(user, script.name); !held && sure {
				path = temp
				// Two scripts fit, so only a site script that is evidence
				// itself counts for more than a review.
			} else if risk := p.judgePath(path); risk == nil || risk.severity != alert.Critical {
				return &phpScriptRisk{severity: alert.High, place: systemTempDir(temp) + "/"}
			}
		}
	}
	if path == "" {
		return script.unknownRisk(p.ctx, pid)
	}
	risk := p.judgePath(path)
	if script.behindTitle && risk != nil && risk.severity == alert.Critical && !ownScript(pid, user, path) {
		// Anybody can put a title in front of a script and delete that script,
		// so only a script the title can have named speaks for the process.
		if held, _ := p.siteHolds(user, script.name); held {
			return &phpScriptRisk{severity: alert.High, place: risk.place}
		}
	}
	return risk
}

func (p *phpScripts) judgePath(path string) *phpScriptRisk {
	// A link can lead out of a site, and a script can be deleted while it
	// runs, so the name and what it leads to both count.
	named, real := filepath.Clean(path), followScriptPath(path)
	for _, path := range []string{named, real} {
		if dir := systemTempDir(path); dir != "" {
			return &phpScriptRisk{alert.Critical, dir + "/", real}
		}
	}
	for _, place := range phpScriptPlaces {
		if !strings.Contains(named, place) && !strings.Contains(real, place) {
			continue
		}
		if place != "/wp-content/uploads/" {
			// A site can have such a directory of its own.
			sites, known := p.sites()
			if !known || sites.Lookup(named) != "" || sites.Lookup(real) != "" {
				return &phpScriptRisk{alert.High, place, real}
			}
		}
		return &phpScriptRisk{alert.Critical, place, real}
	}
	return nil
}

// pathBelowSite completes the name of a worker's script with the site it can
// belong to: the script can have moved away from its directory, or a linked
// directory has another name. Only sites of the worker's own account count. If
// two scripts fit, or one in a site that can be of any account, the answer is
// "".
func (p *phpScripts) pathBelowSite(user string, script phpScript) string {
	if !script.tail {
		return ""
	}
	sites, _ := p.sites()
	found := ""
	for root := range sites.roots {
		for _, path := range pathsBelow(root, script.name) {
			if _, err := osFS.Lstat(path); err != nil {
				continue
			}
			own, other := workerSite(user, root)
			if other {
				continue
			}
			if !own || found != "" && followScriptPath(found) != followScriptPath(path) {
				return ""
			}
			found = path
		}
	}
	return found
}

// pathsBelow returns every path below dir that can end with name, when name
// shows some of dir.
func pathsBelow(dir, name string) (paths []string) {
	for i, c := range name {
		if c == '/' && strings.HasSuffix(dir, name[:i]) {
			paths = append(paths, dir+name[i:])
		}
	}
	return paths
}

// pathBelowTemp completes the name of a worker's script with a file of its own
// account in a system temporary directory.
func (p *phpScripts) pathBelowTemp(pid, user string, script phpScript) string {
	if !script.tail || user == "" {
		return ""
	}
	for _, dir := range quarantineExtraRoots {
		path, whole := p.search(user, filepath.Join("/proc", pid, "root", dir), dir, script.name)
		if path != "" {
			return path
		}
		if !whole {
			markCheckIncomplete(p.ctx, "php_processes")
		}
	}
	return ""
}

// workerSite reports whether a site is of the worker's account or of another
// one. Neither is certain when root or a service owns the directory of a site
// outside every home.
func workerSite(user, root string) (own, other bool) {
	for _, dir := range []string{root, homeAccountRoot(root)} {
		info, err := osFS.Stat(dir)
		if err != nil {
			continue
		}
		if userOwns(user, info) {
			return true, false
		}
		uid, _, err := ownerFromInfo(info)
		other = other || err == nil && uid >= 1000
	}
	return false, other
}

// siteHolds reports whether a site that can be of the worker's account has a
// script whose path ends in name. sure is false when a site can have one that
// CSM does not find.
func (p *phpScripts) siteHolds(user, name string) (held, sure bool) {
	sites, sure := p.sites()
	owned := false
	for root := range sites.roots {
		own, other := workerSite(user, root)
		if other {
			continue
		}
		owned = owned || own
		path, whole := p.search(user, root, root, name)
		if path != "" {
			return true, true
		}
		sure = sure && whole
	}
	return false, sure && owned
}

// phpSearch is a search below a directory for the script a user runs.
type phpSearch struct {
	info            os.FileInfo
	mount           string // How the kernel names the mount of the directory.
	user, dir, name string
	path            string // The script, or "".
	whole           bool   // Without a script, reports that there is none.
}

// search looks below dir for a script whose path ends in name. Without one,
// whole reports that there is none. The process sees dir as shown, which
// differs for a temporary directory. There the script must be of the user.
// Links are not followed. The answer is kept, not the names: many workers can
// ask the same, an account can have many files.
func (p *phpScripts) search(user, dir, shown, name string) (path string, whole bool) {
	// A name is part of a command line, which can be longer than any path.
	if len(name) >= unix.PathMax {
		return "", true
	}
	top, err := osFS.Open(dir + "/")
	if err != nil {
		return "", !procReadFailed(err)
	}
	defer func() { _ = top.Close() }()
	info, err := top.Stat()
	fd := strconv.Itoa(int(top.Fd())) // #nosec G115 -- a descriptor fits.
	// The same directory can have other mounts below it in another process.
	mount, mountErr := osFS.ReadFile("/proc/self/fdinfo/" + fd)
	if err != nil || mountErr != nil {
		return "", false
	}
	temp := dir != shown
	if temp {
		dir = "/proc/self/fd/" + fd // The process can end during the search.
	}
	for _, s := range p.searches {
		if s.user == user && s.dir == shown && s.name == name && s.mount == string(mount) && os.SameFile(s.info, info) &&
			(s.path != "" || s.whole || !temp) {
			return s.path, s.whole
		}
	}
	s := &phpSearch{info: info, mount: string(mount), user: user, dir: shown, name: strings.Clone(name), whole: true}
	if user != "" {
		p.searches = append(p.searches, s)
	}
	left, started := p.left[user]
	if !started {
		left = lsphpSearchBytes
	}
	defer func() { p.left[user] = left }()
	fits := func(path string) bool {
		info, err := osFS.Lstat(dir + path)
		return err == nil && (!temp || !info.IsDir() && userOwns(user, info))
	}
	for below := []string{"/"}; len(below) > 0; below = below[1:] {
		d, err := osFS.Open(dir + below[0])
		for err == nil {
			var entries []os.DirEntry
			entries, err = d.ReadDir(1024)
			for _, entry := range entries {
				path := below[0] + entry.Name()
				if left -= len(path) + 64; left < 0 || p.ctx.Err() != nil {
					_ = d.Close()
					s.whole = false
					return "", false
				}
				if entry.IsDir() {
					below = append(below, path+"/")
					continue
				}
				var paths []string
				if strings.HasSuffix(shown+path, name) {
					paths = append(paths, shown+path)
				}
				// Anybody can link to the files of another account.
				link := entry.Type()&os.ModeSymlink != 0
				if link && (!temp || fits(path)) {
					paths = append(paths, pathsBelow(shown+path, name)...)
				}
				for _, path := range paths {
					if fits(strings.TrimPrefix(path, shown)) {
						_ = d.Close()
						s.path = path
						return path, true
					}
				}
				if link && !temp {
					target, statErr := osFS.Stat(dir + path)
					s.whole = s.whole && (statErr != nil || !target.IsDir())
				}
			}
		}
		_ = d.Close()
		// A directory that is gone can be at another place now.
		if err != io.EOF {
			s.whole = false
		}
	}
	return "", s.whole
}

// phpScript is the script an lsphp process names.
type phpScript struct {
	name string
	// whole is false when the name can lack its start or its end.
	whole bool
	// tail marks a name from the title of a worker, which can lack its start.
	tail bool
	// behindTitle marks an argument that can be the end of an older title.
	behindTitle bool
}

// phpProcessScripts reads the scripts a command line can name. A worker puts
// its script in its title and can leave the end of an older title behind it.
// On the command line it is the first argument that is no option. Any program
// can start with a name that looks like a title, so both count.
func phpProcessScripts(ctx context.Context, pid string, cmdline []byte) (scripts []phpScript) {
	args := strings.Split(string(cmdline), "\x00")
	ended := len(args) - 1
	if name, path, ok := strings.Cut(args[0], ":"); ok && isLSPHP(name) {
		scripts = append(scripts, phpScript{name: path, whole: ended > 0 && wholeLSPHPTitle(ctx, pid, args[0], path), tail: ended > 0})
	}
	for i := 1; i < len(args); i++ {
		switch {
		case strings.HasPrefix(args[i], "-b"), strings.HasPrefix(args[i], "-c"):
			i++
		case strings.HasPrefix(args[i], "-"):
		default:
			return append(scripts, phpScript{name: args[i], whole: i < ended, behindTitle: len(scripts) > 0})
		}
	}
	return scripts
}

// wholeLSPHPTitle reports whether a title had room for the full script path.
func wholeLSPHPTitle(ctx context.Context, pid, title, path string) bool {
	if !filepath.IsAbs(path) || len(path) >= lsphpTitlePath {
		return false
	}
	stat, statOK := readPHPProcessFile(ctx, pid, "stat")
	environ, environOK := readPHPProcessFile(ctx, pid, "environ")
	// Newer builds also stop at the end of the original command line, so a
	// title that fills it exactly can be cut. The administrator can set
	// another length.
	return statOK && environOK && procArgSize(stat) != uint64(len(title))+1 &&
		!strings.Contains(string(environ), "LSAPI_MAX_CMD_SCRIPT_PATH_LEN=")
}

// readPHPProcessFile also succeeds for a process that has exited: what it was
// running is still worth a finding, and nothing is left to stop.
func readPHPProcessFile(ctx context.Context, pid, name string) ([]byte, bool) {
	data, err := osFS.ReadFile(filepath.Join("/proc", pid, name))
	if procReadFailed(err) {
		markCheckIncomplete(ctx, "php_processes")
		return nil, false
	}
	return data, true
}

// procArgSize returns the size of the memory the kernel reserved for the
// command line, from /proc/<pid>/stat, or 0 when it does not tell.
func procArgSize(stat []byte) uint64 {
	const argStart, argEnd = 45, 46 // Counted from the state, the first field after the name.
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	if len(fields) <= argEnd {
		return 0
	}
	start, startErr := strconv.ParseUint(string(fields[argStart]), 10, 64)
	end, endErr := strconv.ParseUint(string(fields[argEnd]), 10, 64)
	if startErr != nil || endErr != nil || end < start {
		return 0
	}
	return end - start
}

// path returns the absolute path of the script as the process sees it, or ""
// when it is not certain.
func (s phpScript) path(ctx context.Context, pid string) string {
	if s.whole && filepath.IsAbs(s.name) {
		return s.name
	}
	cwd := phpProcessCwd(ctx, pid)
	if cwd == "" || !s.whole && !s.tail {
		return ""
	}
	name := s.name
	if s.tail {
		// PHP works in the directory of the script while a worker runs it,
		// unless the script moves away.
		if name = s.nameIn(pid, cwd); name == "" {
			return ""
		}
	}
	if !scriptInCwd(pid, cwd, name) {
		return ""
	}
	return cwd + "/" + name
}

// nameIn returns the file name of a script from the end of its path, or ""
// when the script is not in cwd.
func (s phpScript) nameIn(pid, cwd string) string {
	if slash := strings.LastIndexByte(s.name, '/'); slash >= 0 {
		if strings.HasSuffix(strings.TrimSuffix(cwd, "/")+s.name[slash:], s.name) {
			return s.name[slash+1:]
		}
		return ""
	}
	dir, err := osFS.Open(filepath.Join("/proc", pid, "cwd"))
	if err != nil {
		return ""
	}
	defer func() { _ = dir.Close() }()
	for read := 0; read < lsphpTitleNames; {
		names, err := dir.Readdirnames(1024)
		for _, name := range names {
			if strings.HasSuffix(name, s.name) && scriptInCwd(pid, cwd, name) {
				return name
			}
		}
		if err != nil {
			return ""
		}
		read += len(names)
	}
	return ""
}

// unknownRisk covers a script whose directory is not certain. The visible part
// can belong to a site, so it is only something to review.
func (s phpScript) unknownRisk(ctx context.Context, pid string) *phpScriptRisk {
	for _, place := range phpScriptPlaces {
		if strings.Contains(s.name, place) {
			return &phpScriptRisk{severity: alert.High, place: place}
		}
	}
	cwd := phpProcessCwd(ctx, pid)
	dir := systemTempDir(cwd)
	if !s.tail || dir == "" {
		return nil
	}
	// A deleted script is no longer there to confirm it.
	slash := strings.LastIndexByte(s.name, '/')
	if slash < 0 || strings.HasSuffix(cwd+s.name[slash:], s.name) || scriptInCwd(pid, cwd, s.name[slash+1:]) {
		return &phpScriptRisk{severity: alert.High, place: dir + "/"}
	}
	return nil
}

// phpProcessCwd returns the working directory as the process names it, or "".
// A process in a cage has its own root.
func phpProcessCwd(ctx context.Context, pid string) string {
	cwd, err := osFS.Readlink(filepath.Join("/proc", pid, "cwd"))
	root, rootErr := osFS.Readlink(filepath.Join("/proc", pid, "root"))
	if procReadFailed(err) || procReadFailed(rootErr) {
		markCheckIncomplete(ctx, "php_processes")
		return ""
	}
	if !filepath.IsAbs(cwd) {
		return ""
	}
	cwd = strings.TrimSuffix(cwd, " (deleted)")
	if root != "" && root != "/" && isPathWithinOrEqual(cwd, root) {
		return filepath.Join("/", strings.TrimPrefix(cwd, root))
	}
	return cwd
}

// scriptInCwd reports whether the working directory of the process has the
// script name. Anybody can put a file with that name in a shared temporary
// directory, so there it must belong to the account of the process.
func scriptInCwd(pid, cwd, name string) bool {
	// Join would resolve a leading ".." before the kernel follows cwd.
	info, err := osFS.Lstat("/proc/" + pid + "/cwd/" + name)
	if err != nil || info.IsDir() {
		return false
	}
	if systemTempDir(filepath.Join(cwd, name)) == "" {
		return true
	}
	return userOwns(getProcessUID(pid), info)
}

// ownScript reports whether the process sees a file of this user at path.
func ownScript(pid, user, path string) bool {
	info, err := osFS.Lstat("/proc/" + pid + "/root" + path)
	return err == nil && !info.IsDir() && userOwns(user, info)
}

func userOwns(user string, info os.FileInfo) bool {
	uid, _, err := ownerFromInfo(info)
	return err == nil && strconv.Itoa(uid) == user
}

// followScriptPath resolves links as far as the path exists. The walk stops
// at the first missing name with the links before it already followed, so a
// deleted script still tells its directory.
func followScriptPath(path string) string {
	real, err := filepath.EvalSymlinks(path)
	var missing *os.PathError
	if errors.As(err, &missing) {
		return missing.Path
	}
	if err != nil {
		return path
	}
	return real
}

// systemTempDir returns the shared temporary directory path is in, or "".
func systemTempDir(path string) string {
	for _, dir := range quarantineExtraRoots {
		if path != "" && (isPathWithinOrEqual(path, dir) || isPathWithinOrEqual(path, followScriptPath(dir))) {
			return dir
		}
	}
	return ""
}
