package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/safepath"
)

// Seams for tests, which cannot mount a site read-only or swap a directory
// between two steps of one action.
var (
	siteWriteAccess = (*safepath.Dir).WriteAccess
	openSiteParent  = safepath.OpenDirNoFollow
)

// SiteActions selects discovered sites for one action an operator started.
// It discovers on first use, so a file the fix roots cover costs nothing.
// Keep it no longer than one action, one bulk request or one scan batch: a
// configuration edit after that first use is not seen, nor is a link moved on
// the way to a variable root. A changed site directory, owner or site link is,
// because every file checks its own site again.
type SiteActions struct {
	ctx   context.Context
	cfg   *config.Config
	once  sync.Once
	sites SiteRoots
	// variable is where the variable roots of sites are, resolved once.
	variable []siteBoundary
}

// NewSiteActions is for operator entry points only. Discovery gives no
// automatic response the right to change a file.
func NewSiteActions(ctx context.Context, cfg *config.Config) *SiteActions {
	return &SiteActions{ctx: ctx, cfg: cfg}
}

// SiteTarget is what one file action may use besides the fix roots. The
// zero value adds nothing: that is what every automatic caller passes.
type SiteTarget struct {
	Actions *SiteActions
	// Binding is the site recorded with the finding, nil when none was. The
	// selected site must equal it.
	Binding *alert.SiteBinding
}

// sitePin holds the checked site and the directory of the target open, so
// neither can be swapped or its inode reused during the action. A nil pin
// is a target below the fix roots.
type sitePin struct {
	root, parent *safepath.Dir
	site         *alert.SiteBinding
	// account owns the site, "" when no source gives authority over it.
	account string
}

// resolve admits path like resolveExistingFixPath does. A path outside every
// fix root can also qualify through the discovered site it is in; the caller
// must close the pin and open the target through it.
func (s SiteTarget) resolve(path string, roots []string) (string, os.FileInfo, *sitePin, error) {
	_, err := sanitizeFixPath(path, roots)
	if !s.maySelect(path, roots, err) {
		resolved, info, resolveErr := resolveExistingFixPath(path, roots)
		return resolved, info, nil, resolveErr
	}
	clean := filepath.Clean(path)
	pin, info, err := s.pin(clean, err)
	if err != nil {
		return "", nil, nil, err
	}
	fixAfterPathResolved(clean)
	return clean, info, pin, nil
}

// maySelect reports whether a path that the fix roots refused with err can
// still qualify through a discovered site.
func (s SiteTarget) maySelect(path string, roots []string, err error) bool {
	clean := filepath.Clean(path)
	return s.Actions != nil && errors.Is(err, errOutsideFixRoots) &&
		!slices.ContainsFunc(roots, func(root string) bool { return isPathWithinOrEqual(clean, filepath.Clean(root)) })
}

// lookup is readOnlyFixPath for a re-check, with the site check of a fix. A
// file missing from its pinned site does not exist. A site that vanished,
// changed or is not certain is an error, because it says nothing about the
// file. The caller must close the pin.
func (s SiteTarget) lookup(path string, roots []string) (clean string, info os.FileInfo, exists bool, pin *sitePin, err error) {
	clean, info, exists, err = readOnlyFixPath(path, roots)
	if !s.maySelect(path, roots, err) {
		return clean, info, exists, nil, err
	}
	clean = filepath.Clean(path)
	pin, info, err = s.pin(clean, err)
	if errors.Is(err, errSiteFileMissing) {
		return clean, nil, false, nil, nil
	}
	return clean, info, err == nil, pin, err
}

var errSiteFileMissing = errors.New("file not found")

// pin selects the site of path and opens the directory holding it. outside
// is the answer for a path in no discovered site.
func (s SiteTarget) pin(path string, outside error) (pin *sitePin, info os.FileInfo, err error) {
	if pin, err = s.pinRoot(path, outside); err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			pin.close()
			pin = nil
		}
	}()
	relative, err := filepath.Rel(pin.site.Root, filepath.Dir(path))
	if err != nil {
		return pin, nil, err
	}
	if pin.parent, err = pin.root.Walk(relative); err == nil {
		info, err = pin.parent.Stat(filepath.Base(path))
	}
	switch {
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
		return pin, nil, refuseFileResponse(fmt.Errorf("the path to this file changed or contains a link: %s", EscapeSiteText(path)))
	case errors.Is(err, os.ErrNotExist):
		return pin, nil, fmt.Errorf("%w: %w", errSiteFileMissing, escapedError{err})
	case err != nil:
		return pin, nil, fmt.Errorf("file not found: %w", escapedError{err})
	}
	return pin, info, nil
}

// OpenRestoreTarget opens the place of a quarantined item in the found site
// its record names, and creates the missing directories to it. outside is the
// answer for a path in no found site.
func (s SiteTarget) OpenRestoreTarget(path string, outside error) (*safepath.Target, error) {
	pin, err := s.pinRoot(path, outside)
	if err != nil {
		return nil, err
	}
	defer pin.close()
	if s.Binding == nil {
		return nil, fmt.Errorf("the quarantine record names no site for this item. Nothing was changed. Check the directory %s, then add it to account_roots to restore there", EscapeSiteText(pin.site.Root))
	}
	if errors.Is(siteWriteAccess(pin.root), syscall.EROFS) {
		return nil, errors.New(siteReadOnly.Error)
	}
	relative, err := filepath.Rel(pin.site.Root, path)
	if err != nil {
		return nil, err
	}
	target, err := safepath.OpenTargetIn(pin.root, relative, true)
	switch {
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
		return nil, fmt.Errorf("the path to this item changed or contains a link: %s", EscapeSiteText(path))
	case err != nil:
		return nil, escapedError{err}
	}
	target.RootPath = pin.site.Root
	return target, nil
}

// pinRoot selects the site of path and opens its directory.
func (s SiteTarget) pinRoot(path string, outside error) (*sitePin, error) {
	a := s.Actions
	if a == nil || platform.Detect().Panel != platform.PanelNone {
		return nil, outside
	}
	a.once.Do(func() {
		a.sites = discoverSiteRoots(a.ctx, a.cfg).forActions()
		a.variable = a.sites.variableDirs()
	})
	if ctxErr := a.ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	root, found := a.sites.Deepest(path)
	if !found && s.Binding != nil {
		return nil, refuseFileResponse(fmt.Errorf("site discovery no longer finds a site in %s. Nothing was changed. Check the directory, then add it to account_roots to act there", EscapeSiteText(s.Binding.Root)))
	}
	if !found || root.Path == path || !serverDeclaredSite(root) {
		return nil, outside
	}
	for _, gap := range a.sites.boundaries {
		if gap.stops(root, path) {
			return nil, refuseFileResponse(fmt.Errorf("site discovery could not resolve %s, so the site of this file is not certain. Nothing was changed. Run csm doctor for the reason", EscapeSiteText(gap.path)))
		}
	}
	for _, dir := range a.variable {
		// One above the site says nothing about it.
		if !isPathWithinOrEqual(dir.path, root.Path) || !dir.stops(root, path) {
			continue
		}
		return nil, refuseFileResponse(fmt.Errorf("the web server names sites in %s through a variable, so the site of this file is not certain. Nothing was changed. Check the directory, then add it to account_roots to act there", EscapeSiteText(dir.path)))
	}
	if nested := a.sites.Nested(path); len(nested) != 0 {
		return nil, refuseFileResponse(fmt.Errorf("this directory contains another site: %s. Nothing was changed", EscapeSiteText(nested[0])))
	}

	sources := slices.DeleteFunc(root.Sources, func(src SiteSource) bool {
		return src.Kind == "account_roots" || src.Uses&SiteUseFileAction == 0
	})
	if len(sources) == 0 {
		return nil, refuseFileResponse(fmt.Errorf("the web server configuration alone does not allow changes in %s. Nothing was changed. Check the directory, then add it to account_roots to act there", EscapeSiteText(root.Path)))
	}
	changed := refuseFileResponse(fmt.Errorf("the site directory %s was replaced, moved or changed owner. Nothing was changed. Check the directory, then add it to account_roots to act there", EscapeSiteText(root.Path)))
	site := siteBinding(root)
	if s.Binding != nil && *s.Binding != *site {
		return nil, changed
	}
	named, account := false, ""
	for _, src := range sources {
		now, ok := a.stillNames(src, root)
		named = named || ok
		if ok && now.Uses()&SiteUseAccountResponse != 0 {
			account = now.Account
			break
		}
	}
	if !named {
		return nil, changed
	}

	dir, opened, err := openConfiguredSite(root.Path)
	if err != nil {
		return nil, fmt.Errorf("cannot open the site directory: %w", escapedError{fileResponseSourceError(err)})
	}
	if !siteDirectoryMatches(root, opened) {
		_ = dir.Close()
		return nil, changed
	}
	return &sitePin{root: dir, site: site, account: account}, nil
}

// escapedError keeps err but escapes its text, which can quote a name a tenant
// chose.
type escapedError struct{ error }

func (e escapedError) Error() string { return EscapeSiteText(e.error.Error()) }

func (e escapedError) Unwrap() error { return e.error }

// stillNames follows one declaration again from / and reports whether it
// leads to the same directory with the same owner and still permits changes.
func (a *SiteActions) stillNames(src SiteSource, root SiteRoot) (now SiteRoot, ok bool) {
	r := &siteRootsResolver{ctx: a.ctx, records: sync.OnceValues(siteAccounts)}
	now, _, ok = resolveSiteRootPath(siteRootCandidate{Path: src.mapped, Source: src, home: src.home, resolver: r})
	return now, ok && *siteBinding(now) == *siteBinding(root) && now.Uses()&SiteUseFileAction != 0
}

func (p *sitePin) close() {
	if p == nil {
		return
	}
	if p.parent != nil {
		_ = p.parent.Close()
	}
	_ = p.root.Close()
}

// open is openFixTarget in the pinned directory, while path still leads there.
func (p *sitePin) open(path string, expected os.FileInfo) (*cleanTarget, error) {
	return p.openFlags(path, expected, os.O_RDONLY)
}

func (p *sitePin) openFlags(path string, expected os.FileInfo, flags int) (*cleanTarget, error) {
	if p == nil {
		return openFixTargetFlags(path, expected, flags)
	}
	if err := p.inPlace(path); err != nil {
		return nil, err
	}
	dir, err := p.parent.Walk(".")
	if err != nil {
		return nil, err
	}
	target, err := openCleanTargetIn(dir, path, filepath.Base(path), flags)
	if target, err = requireFixTarget(target, err, expected); err != nil {
		return nil, err
	}
	target.inPlace = func() error { return p.inPlace(path) }
	return target, nil
}

// inPlace refuses once path no longer leads to the pinned directory. The
// pinned one may be out of the site by then, and a change there would report
// success for a path it did not touch.
func (p *sitePin) inPlace(path string) error {
	same := false
	now, err := openSiteParent(filepath.Dir(path))
	if err == nil {
		same, err = now.SameFile(p.parent)
		_ = now.Close()
	}
	if err != nil && !errors.Is(fileResponseSourceError(err), errFileResponseRefused) {
		return fmt.Errorf("cannot check the directory of %s again: %w", EscapeSiteText(path), escapedError{err})
	}
	if !same {
		return refuseFileResponse(fmt.Errorf("the directory of %s was moved or replaced. Nothing was changed", EscapeSiteText(path)))
	}
	return nil
}

// stillAt reports an error once the file at path is not the opened one. A
// permission fix changes the opened file, wherever its owner moved it.
func (p *sitePin) stillAt(path string, opened os.FileInfo) error {
	if p == nil {
		return nil
	}
	if p.inPlace(path) == nil {
		if now, err := p.parent.Stat(filepath.Base(path)); err == nil && os.SameFile(now, opened) {
			return nil
		}
	}
	return fmt.Errorf("the file at %s is another one or gone", EscapeSiteText(path))
}

// move is quarantineTargetFn from the pinned directory, while path still leads
// there. Both moves compare again right before they take the name.
func (p *sitePin) move(path, qPath string, info os.FileInfo, data []byte) error {
	return p.moveScanned(path, qPath, info, data, nil)
}

// moveScanned moves a regular file only while it is the version that was read
// and still starts with scannedHead. Without scannedHead it is move.
func (p *sitePin) moveScanned(path, qPath string, info os.FileInfo, data, scannedHead []byte) error {
	if err := p.inPlace(path); err != nil {
		return err
	}
	if info.IsDir() {
		return quarantineDirectoryIn(p.parent, path, qPath, info, data, func() error { return p.inPlace(path) })
	}
	return quarantineSiteFile(p.parent, path, qPath, info, data, scannedHead)
}

// binding is what a recovery record keeps, so a restore can check the site.
func (p *sitePin) binding() *alert.SiteBinding {
	if p == nil {
		return nil
	}
	return p.site
}

// siteReadOnly answers before anything is copied, so a retry leaves no pile
// of backups. Other write errors come from the write itself.
var siteReadOnly = RemediationResult{Refused: true, Error: "The CSM service has no write access to this site. Nothing was changed."}

func (p *sitePin) readOnly() bool {
	return p != nil && errors.Is(siteWriteAccess(p.parent), syscall.EROFS)
}

// crontabOf refuses the crontab of a site owner unless the site gives
// authority over that account and the file belongs to it. A path below the
// fix roots needs neither.
func (p *sitePin) crontabOf(path string, info os.FileInfo) error {
	if p == nil {
		return nil
	}
	if p.account == "" {
		return refuseFileResponse(fmt.Errorf("the site %s has no regular account whose crontab CSM may change. Nothing was changed", EscapeSiteText(p.site.Root)))
	}
	if owner, err := wpCronOwnerName(info); err != nil || owner != p.account || info.Sys().(*syscall.Stat_t).Uid != p.site.UID {
		return refuseFileResponse(fmt.Errorf("%s does not belong to the owner of its site. Nothing was changed", EscapeSiteText(path)))
	}
	return nil
}

// maxCronCodeEntries bounds each directory cronCode lists.
var maxCronCodeEntries = 4096

// cronCode refuses a cron job for the install in dir while an account other
// than the site owner could replace what the job runs: a directory on the way
// from / to it, the files that start WordPress, or a plugin, theme or drop-in.
// config is wp-config.php. Files deeper in a plugin or theme are not checked,
// nor are the uploads, which the web server may have to write.
func (p *sitePin) cronCode(dir string, config []byte) error {
	if p == nil {
		return nil
	}
	if err := p.cronPath(dir); err != nil {
		return err
	}
	for _, name := range []string{"wp-cron.php", "wp-load.php", "wp-settings.php", "wp-config.php"} {
		if err := p.cronEntry(p.parent, filepath.Join(dir, name), true); err != nil {
			return err
		}
	}
	for _, name := range []string{"WP_CONTENT_DIR", "WP_PLUGIN_DIR", "WPMU_PLUGIN_DIR"} {
		if bytes.Contains(config, []byte(name)) {
			return refuseCron(filepath.Join(dir, "wp-config.php"), "names "+name)
		}
	}
	includes, err := p.cronDir(p.parent, filepath.Join(dir, "wp-includes"))
	if err != nil {
		return err
	}
	if includes == nil {
		return refuseCron(filepath.Join(dir, "wp-includes"), "is missing")
	}
	_ = includes.Close()

	path := filepath.Join(dir, "wp-content")
	content, err := p.cronDir(p.parent, path)
	if content == nil || err != nil {
		return err
	}
	defer func() { _ = content.Close() }()
	if err := p.cronEntries(content, path, func(name string) bool { return strings.HasSuffix(name, ".php") }); err != nil {
		return err
	}
	for _, name := range []string{"plugins", "themes", "mu-plugins"} {
		sub, err := p.cronDir(content, filepath.Join(path, name))
		if err != nil {
			return err
		}
		if sub == nil {
			continue
		}
		err = p.cronEntries(sub, filepath.Join(path, name), func(string) bool { return true })
		_ = sub.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func refuseCron(path, problem string) error {
	return refuseFileResponse(fmt.Errorf("%s %s, so CSM adds no cron job that runs this site as its owner. Nothing was changed. Correct it, or add the cron job by hand", EscapeSiteText(path), problem))
}

// cronPath checks every directory from / to dir without following a link. The
// job opens this path again at every run.
func (p *sitePin) cronPath(dir string) error {
	current, err := safepath.OpenDirNoFollow("/")
	if err != nil {
		return err
	}
	defer func() { _ = current.Close() }()
	path := "/"
	for _, name := range append([]string{"."}, strings.Split(strings.TrimPrefix(dir, "/"), "/")...) {
		next, err := current.Walk(name)
		path = filepath.Join(path, name)
		if err != nil {
			return refuseCron(path, "is a link, changed or cannot be read")
		}
		_ = current.Close()
		current = next
		info, err := current.Info()
		if err != nil {
			return refuseCron(path, "cannot be read")
		}
		inSite := isPathWithinOrEqual(path, p.site.Root)
		// In a sticky directory of root nobody else can rename the next entry,
		// whose owner this loop checks next.
		if !inSite && info.Mode()&os.ModeSticky != 0 && siteEntryUID(path, info) == 0 {
			continue
		}
		if err := p.cronOwned(path, info); err != nil {
			return err
		}
		if path == p.site.Root {
			if same, err := current.SameFile(p.root); err != nil || !same {
				return refuseCron(path, "was moved or replaced")
			}
		}
	}
	if same, err := current.SameFile(p.parent); err != nil || !same {
		return refuseCron(path, "was moved or replaced")
	}
	return nil
}

func (p *sitePin) cronOwned(path string, info os.FileInfo) error {
	if uid := siteEntryUID(path, info); uid != 0 && uid != p.site.UID {
		return refuseCron(path, "belongs to another account")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return refuseCron(path, "can be written by its group or by others")
	}
	return nil
}

// cronEntry checks the entry of dir at path.
func (p *sitePin) cronEntry(dir *safepath.Dir, path string, fileOnly bool) error {
	info, err := dir.Stat(filepath.Base(path))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return refuseCron(path, "is missing")
	case errors.Is(err, syscall.ELOOP):
		return refuseCron(path, "is a link")
	case err != nil:
		return refuseCron(path, "cannot be read")
	case !info.Mode().IsRegular() && (fileOnly || !info.IsDir()):
		return refuseCron(path, "is not a regular file")
	}
	return p.cronOwned(path, info)
}

// cronDir opens and checks the directory at path, nil when it does not exist.
func (p *sitePin) cronDir(parent *safepath.Dir, path string) (*safepath.Dir, error) {
	dir, err := parent.Walk(filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, refuseCron(path, "is a link, not a directory or cannot be read")
	}
	info, err := dir.Info()
	if err != nil {
		err = refuseCron(path, "cannot be read")
	} else {
		err = p.cronOwned(path, info)
	}
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

// cronEntries checks the direct entries of dir that loaded names.
func (p *sitePin) cronEntries(dir *safepath.Dir, path string, loaded func(name string) bool) error {
	entries, err := dir.ReadDirN(maxCronCodeEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return refuseCron(path, "cannot be read")
	}
	if len(entries) > maxCronCodeEntries {
		return refuseCron(path, "has too many entries to check")
	}
	for _, entry := range entries {
		if !loaded(entry.Name()) {
			continue
		}
		if err := p.cronEntry(dir, filepath.Join(path, entry.Name()), false); err != nil {
			return err
		}
	}
	return nil
}

// siteEntryUID is the owner of the entry at path. Tests model owners with it.
var siteEntryUID = func(_ string, info os.FileInfo) uint32 { return info.Sys().(*syscall.Stat_t).Uid }
