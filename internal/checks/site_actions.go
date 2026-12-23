package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	// scan marks the quarantine of a scan. Its findings keep the site they
	// were made in, so an account_roots entry does not lift a refusal.
	scan bool
	// operator marks a clean an operator started. An automatic one answers a
	// read-only file before it takes a slot.
	operator bool
}

// sitePin holds the checked site and the directory of the target open, so
// neither can be swapped or its inode reused during the action. A nil pin
// is a target below the fix roots.
type sitePin struct {
	root, parent *safepath.Dir
	site         *alert.SiteBinding
	declared     func() bool
	// Only the quarantine step of an account scan supplies a file identity.
	scanIdentity string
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
	return s.Actions != nil && filepath.Clean(path) == path && outsideEveryRoot(path, roots, err)
}

func outsideEveryRoot(path string, roots []string, err error) bool {
	clean := filepath.Clean(path)
	return errors.Is(err, errOutsideFixRoots) &&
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

// listSiteAdvice ends the refusals that an account_roots entry can lift.
const listSiteAdvice = "Check the directory, then add it to account_roots, " + AccountRootsSteps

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
		return nil, fmt.Errorf("the quarantine record names no site for this item. The item belongs in %s. Nothing was changed. %s", EscapeSiteText(pin.site.Root), listSiteAdvice)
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
	// The target owns its own handle after this function closes the pin.
	declared, rootPath := pin.declared, pin.site.Root
	target.CheckRoot = func(held *safepath.Dir) error {
		if !declared() {
			return errors.New("restore root changed")
		}
		now, err := safepath.OpenDirNoFollow(rootPath)
		if err != nil {
			return fmt.Errorf("restore root changed: %w", err)
		}
		same, err := now.SameFile(held)
		_ = now.Close()
		if err != nil {
			return err
		}
		if !same {
			return errors.New("restore root changed")
		}
		return nil
	}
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
		return nil, refuseFileResponse(fmt.Errorf("site discovery no longer finds a site in %s. Nothing was changed. %s", EscapeSiteText(s.Binding.Root), listSiteAdvice))
	}
	if !found || !serverDeclaredSite(root) {
		return nil, outside
	}
	if root.Path == path {
		return nil, refuseFileResponse(fmt.Errorf("%s is itself a site directory. CSM changes only what is inside a site. Nothing was changed", EscapeSiteText(path)))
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
		return nil, refuseFileResponse(fmt.Errorf("the web server names sites in %s through a variable, so the site of this file is not certain. Nothing was changed. %s", EscapeSiteText(dir.path), listSiteAdvice))
	}
	if nested := a.sites.Nested(path); len(nested) != 0 {
		return nil, refuseFileResponse(fmt.Errorf("this directory contains another site: %s. Nothing was changed", EscapeSiteText(nested[0])))
	}

	if s.Binding != nil && s.Binding.Root != root.Path {
		return nil, refuseFileResponse(fmt.Errorf("this path was recorded for the site %s, but is now in the site %s. Nothing was changed. Scan again. If you cannot, or if you restore: %s", EscapeSiteText(s.Binding.Root), EscapeSiteText(root.Path), listSiteAdvice))
	}

	sources := slices.DeleteFunc(root.Sources, func(src SiteSource) bool {
		return src.Kind == "account_roots" || src.Uses&SiteUseFileAction == 0
	})
	if len(sources) == 0 {
		return nil, refuseFileResponse(fmt.Errorf("the web server configuration alone does not allow changes in %s. Nothing was changed. %s", EscapeSiteText(root.Path), listSiteAdvice))
	}
	changed := s.replaced(root.Path)
	site := siteBinding(root)
	declared := func() bool {
		return slices.ContainsFunc(sources, func(src SiteSource) bool { return a.stillNames(src, root) })
	}
	if s.Binding != nil && *s.Binding != *site || !declared() {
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
	return &sitePin{root: dir, site: site, declared: declared}, nil
}

func (s SiteTarget) replaced(root string) error {
	advice := listSiteAdvice
	if s.scan {
		advice = "Check the directory, then scan again"
	}
	return refuseFileResponse(fmt.Errorf("the site directory %s was replaced, moved or changed owner. Nothing was changed. %s", EscapeSiteText(root), advice))
}

// permit keeps the checked site open through both cleaning and quarantine.
// Below the fix roots the binding guards against a changed site but a
// restore needs no site record.
func (s SiteTarget) permit(path string, roots []string) (*sitePin, *alert.SiteBinding, error) {
	if s.Binding != nil && !siteStillBound(s.Binding) {
		return nil, nil, s.replaced(s.Binding.Root)
	}
	_, err := sanitizeFixPath(path, roots)
	switch {
	case !outsideEveryRoot(path, roots, err):
		return nil, nil, nil
	case s.Actions == nil:
		return nil, s.Binding, nil
	case !s.maySelect(path, roots, err):
		return nil, nil, err
	}
	pin, _, err := s.pin(path, err)
	return pin, pin.binding(), err
}

// siteStillBound reports whether the directory at a recorded site is still the
// recorded one, with the same owner.
func siteStillBound(b *alert.SiteBinding) bool {
	dir, info, err := openConfiguredSite(b.Root)
	if err != nil {
		return false
	}
	_ = dir.Close()
	return siteDirectoryMatches(SiteRoot{Dev: b.Dev, Ino: b.Ino, UID: b.UID}, info)
}

// escapedError keeps err but escapes its text, which can quote a name a tenant
// chose.
type escapedError struct{ error }

func (e escapedError) Error() string { return EscapeSiteText(e.error.Error()) }

func (e escapedError) Unwrap() error { return e.error }

// stillNames follows one declaration again from / and reports whether it
// leads to the same directory with the same owner and still permits changes.
func (a *SiteActions) stillNames(src SiteSource, root SiteRoot) bool {
	r := &siteRootsResolver{ctx: a.ctx, records: sync.OnceValues(siteAccounts)}
	now, _, ok := resolveSiteRootPath(siteRootCandidate{Path: src.mapped, Source: src, home: src.home, resolver: r})
	return ok && *siteBinding(now) == *siteBinding(root) && now.Uses()&SiteUseFileAction != 0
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
		return nil, fmt.Errorf("%w. Nothing was changed", err)
	}
	dir, err := p.parent.Walk(".")
	if err != nil {
		return nil, err
	}
	target, err := openCleanTargetIn(dir, path, filepath.Base(path), flags)
	if target, err = requireFixTarget(target, err, expected); err != nil {
		return nil, err
	}
	target.pin = p
	return target, nil
}

// inPlace refuses once path no longer leads to the pinned directory. The
// pinned one may be out of the site by then, and a change there would report
// success for a path it did not touch.
func (p *sitePin) inPlace(path string) error {
	if p == nil {
		return nil
	}
	// The parent can be unchanged across a release or ownership change.
	if !p.declared() {
		return refuseFileResponse(fmt.Errorf("the site of %s changed during the operation", EscapeSiteText(path)))
	}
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
		return refuseFileResponse(fmt.Errorf("the directory of %s was moved or replaced", EscapeSiteText(path)))
	}
	return nil
}

// stillAt checks the location of an installed replacement.
func (p *sitePin) stillAt(path string, opened os.FileInfo) error {
	if p == nil {
		return nil
	}
	_, err := p.currentFile(path, opened)
	return err
}

// Chmod and truncate affect every name for the same file. Check the link
// count at the same time as the name, before and after the change.
func (t *cleanTarget) checkInPlaceWrite(mode os.FileMode) error {
	if t.pin == nil {
		return nil
	}
	now, err := t.pin.currentFile(t.Path, t.Info)
	if err != nil {
		return err
	}
	if st, ok := now.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return refuseFileResponse(fmt.Errorf("the file at %s must have a single hard link", EscapeSiteText(t.Path)))
	}
	if now.Mode().Perm() != mode {
		return refuseFileResponse(fmt.Errorf("permissions on %s changed to %o", EscapeSiteText(t.Path), now.Mode().Perm()))
	}
	return nil
}

func (p *sitePin) currentFile(path string, opened os.FileInfo) (os.FileInfo, error) {
	if err := p.inPlace(path); err != nil {
		return nil, err
	}
	now, err := p.parent.Stat(filepath.Base(path))
	if err != nil && !errors.Is(fileResponseSourceError(err), errFileResponseRefused) {
		return nil, fmt.Errorf("cannot check %s again: %w", EscapeSiteText(path), escapedError{err})
	}
	if err != nil || !os.SameFile(now, opened) {
		return nil, refuseFileResponse(fmt.Errorf("the file at %s is another one or gone", EscapeSiteText(path)))
	}
	return now, nil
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
	var err error
	if info.IsDir() {
		err = quarantineDirectoryIn(p.parent, path, qPath, info, data, func() error { return p.inPlace(path) })
	} else {
		err = quarantineSiteFile(p, path, qPath, info, data, scannedHead)
	}
	warning, completed := completedQuarantineWarning(err)
	if err != nil && !completed {
		return err
	}
	// A successful fix clears the finding. Keep it open if the original
	// name was filled again, including during the final directory sync.
	problem := p.inPlace(path)
	if problem == nil {
		if _, statErr := p.parent.Stat(filepath.Base(path)); errors.Is(statErr, os.ErrNotExist) {
			return err
		}
		problem = fmt.Errorf("cannot confirm removal of %s", EscapeSiteText(path))
	}
	message := fmt.Sprintf("item quarantined at %s, but %v. Check the original path", EscapeSiteText(qPath), problem)
	if completed {
		message += ". Warning: " + EscapeSiteText(warning)
	}
	return &quarantineCompletedWarning{message: message, keepOpen: true}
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

// fileReadOnly is the same answer for an account file outside a site.
var fileReadOnly = RemediationResult{Refused: true, Error: "The CSM service has no write access to this file. Nothing was changed."}

func (p *sitePin) readOnlyRefusal() RemediationResult {
	if p == nil {
		return fileReadOnly
	}
	return siteReadOnly
}

// readOnly asks about the directory of path, which a nil pin does not hold.
func (p *sitePin) readOnly(path string) bool {
	if p == nil {
		return fileResponseReadOnly(path)
	}
	return errors.Is(siteWriteAccess(p.parent), syscall.EROFS)
}
