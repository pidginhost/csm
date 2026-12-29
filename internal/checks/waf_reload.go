package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/integration/webserver"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// ErrModSecReloadNotConfigured reports a CSM rule section that differs from
// the last one the web server reloaded, on a host with no reload command.
var ErrModSecReloadNotConfigured = errors.New("modsec.reload_command is not set, so CSM cannot confirm its updated ModSecurity rules are active; they apply at the next web server reload")

// modsecActiveSectionKey holds the hash of the CSM section on disk at the last
// successful reload. Comparing against it, rather than reloading when a write
// happens, also activates sections written by the installer or an upgrade.
const modsecActiveSectionKey = "modsec:active_section_sha256"

var modsecReloadRunner = modsec.Reload

// vpDestPaths are the ModSecurity user configuration files CSM writes its
// section into, in order of preference.
var vpDestPaths = []string{
	"/etc/apache2/conf.d/modsec/modsec2.user.conf",
	"/usr/local/apache/conf/modsec2.user.conf",
}

// ModSecReloadReconciler is owned by the daemon and shared by startup and all
// its scans. A CLI opening the store must not implicitly gain reload authority.
type ModSecReloadReconciler struct {
	mu      sync.Mutex
	db      *store.DB
	active  string
	pending bool // a successful reload whose metadata write needs retrying

	refused   error // why the web server turned down refusedRules
	refusedAt time.Time
	refusedOf [sha256.Size]byte
}

// modsecRetryAfter spaces attempts to install rules the web server refused:
// each one tests its configuration and may reload it.
const modsecRetryAfter = 24 * time.Hour

var modsecRetryNow = time.Now

// modsecRulesPath holds the rules the package ships.
const modsecRulesPath = "/opt/csm/configs/csm_modsec_custom.conf"

type managedModSec interface {
	Install() (webserver.Result, error)
	Reload() error
	Digest() (string, error)
}

var newManagedModSec = func(info platform.Info, rules []byte, beforeChange func() error) (managedModSec, error) {
	m, err := webserver.NewModSec(info, rules)
	if err != nil {
		return nil, err
	}
	m.BeforeChange = beforeChange
	return m, nil
}

// ReconcileManaged keeps CSM's ModSecurity rules installed and active on
// Apache and Nginx outside cPanel. rulesFile is modsec.rules_file: an operator
// who points it elsewhere manages the rules, and CSM adds none beside them.
func (r *ModSecReloadReconciler) ReconcileManaged(info platform.Info, rulesFile string) error {
	return r.reconcileManaged(info, rulesFile, nil)
}

func (r *ModSecReloadReconciler) reconcileManaged(info platform.Info, rulesFile string, mayDeploy func() bool) error {
	own, ok := modsec.DefaultPaths(info)
	if !ok || info.IsCPanel() || rulesFile != "" && rulesFile != own.Rules {
		return nil
	}
	rules, err := osFS.ReadFile(modsecRulesPath)
	if err != nil {
		return fmt.Errorf("read the CSM ModSecurity rules: %w", err)
	}
	var beforeChange func() error
	if mayDeploy != nil {
		beforeChange = func() error {
			if !mayDeploy() {
				return errFileResponseSuppressed
			}
			return nil
		}
	}
	m, err := newManagedModSec(info, rules, beforeChange)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if mayDeploy != nil && !mayDeploy() {
		return nil
	}
	sum := sha256.Sum256(rules)
	if r.refused != nil && r.refusedOf == sum && modsecRetryNow().Sub(r.refusedAt) < modsecRetryAfter {
		return r.refused
	}
	r.refused = nil
	res, err := m.Install()
	if err != nil {
		if errors.Is(err, webserver.ErrModSecRefused) {
			r.refused, r.refusedAt, r.refusedOf = err, modsecRetryNow(), sum
		}
		return err
	}
	if res.Status == "skipped" {
		return nil
	}
	if res.Status == "ok" {
		csmlog.Info("CSM ModSecurity rules installed", "path", res.SnippetPath)
	}
	return r.activateManaged(m, res.Status == "ok")
}

// activateManaged reloads rules that are current on disk but were not the ones
// last read, as after a crash between the write and the reload.
func (r *ModSecReloadReconciler) activateManaged(m managedModSec, reloaded bool) error {
	r.db = store.Global()
	if r.db == nil {
		return nil
	}
	digest, err := m.Digest()
	if err != nil {
		return err
	}
	if r.active == "" {
		if r.active, err = r.db.ReadMetaString(modsecActiveSectionKey); err != nil {
			return fmt.Errorf("read active CSM ModSecurity rules: %w", err)
		}
	}
	if r.active != digest {
		if !reloaded {
			if err := m.Reload(); err != nil {
				return fmt.Errorf("web server reload for CSM ModSecurity rules: %w", err)
			}
		}
		r.active, r.pending = digest, true
	}
	return r.persistActive()
}

type modsecReloadContextKey struct{}

// WithModSecReload lets daemon scans share their startup reconciler. Contexts
// without one can still deploy rules, but leave activation to the daemon.
func WithModSecReload(ctx context.Context, r *ModSecReloadReconciler) context.Context {
	return context.WithValue(ctx, modsecReloadContextKey{}, r)
}

func deployAndReconcileModSec(ctx context.Context, command string, mayDeploy func() bool) error {
	r, _ := ctx.Value(modsecReloadContextKey{}).(*ModSecReloadReconciler)
	// Serialize the write as well as the reload: a concurrent scan must not
	// truncate the configuration while the web server is reading it.
	if r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
	}
	if !mayDeploy() {
		return nil
	}
	deployVirtualPatches(mayDeploy)
	if r == nil || strings.TrimSpace(command) == "" {
		return nil // only startup warns about an unset command
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.reconcile(command, mayDeploy)
}

// Reconcile activates sections already written by startup or the installer.
// Only failed reloads are repeated; metadata failures retry just the write.
func (r *ModSecReloadReconciler) Reconcile(reloadCommand string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reconcile(reloadCommand, nil)
}

func (r *ModSecReloadReconciler) reconcile(reloadCommand string, mayDeploy func() bool) error {
	db := store.Global()
	if db == nil {
		return nil
	}
	r.db = db
	digest, err := installedVPSectionDigest()
	if err != nil {
		return err
	}
	if digest == "" {
		return nil
	}
	if r.active == "" {
		active, err := db.ReadMetaString(modsecActiveSectionKey)
		if err != nil {
			return fmt.Errorf("read active CSM ModSecurity rules: %w", err)
		}
		r.active = active
	}
	if r.active == digest {
		return r.persistActive()
	}
	if strings.TrimSpace(reloadCommand) == "" {
		return ErrModSecReloadNotConfigured
	}
	if mayDeploy != nil && !mayDeploy() {
		return nil
	}
	if _, err := modsecReloadRunner(reloadCommand); err != nil {
		return fmt.Errorf("web server reload for CSM ModSecurity rules: %w", err)
	}
	r.active, r.pending = digest, true
	csmlog.Info("web server reloaded to activate CSM ModSecurity rules", "command", reloadCommand)
	return r.persistActive()
}

func (r *ModSecReloadReconciler) persistActive() error {
	if !r.pending {
		return nil
	}
	if err := r.db.SetMetaString(modsecActiveSectionKey, r.active); err != nil {
		return fmt.Errorf("web server reloaded, but recording active CSM ModSecurity rules failed: %w", err)
	}
	r.pending = false
	return nil
}

// Deployment can fall back when the preferred file cannot be written. Track
// every installed section so an older preferred copy cannot hide that update.
func installedVPSectionDigest() (string, error) {
	var sums []byte
	var readErr error
	for _, dest := range vpDestPaths {
		data, err := osFS.ReadFile(dest)
		if err != nil {
			if !os.IsNotExist(err) {
				readErr = errors.Join(readErr, fmt.Errorf("read CSM ModSecurity rules in %s: %w", dest, err))
			}
			continue
		}
		begin, _, ok := markerLineBounds(data, vpBeginMarker)
		if !ok {
			continue
		}
		end := vpSectionEnd(data[begin:])
		if end < 0 {
			readErr = errors.Join(readErr, fmt.Errorf("unterminated CSM ModSecurity section in %s", dest))
			continue
		}
		sum := sha256.Sum256(data[begin : begin+end])
		sums = append(sums, sum[:]...)
		overrides := filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf")
		if _, _, included := markerLineBounds(data[begin+end:], vpOverridesIncludeMarker); included {
			raw, err := osFS.ReadFile(overrides)
			if err != nil {
				return "", fmt.Errorf("read CSM ModSecurity overrides: %w", err)
			}
			sum = sha256.Sum256(raw)
			sums = append(sums, sum[:]...)
		}
	}
	if len(sums) == 0 {
		return "", readErr
	}
	// The usual single section is identified by its own hash.
	if len(sums) == sha256.Size {
		return hex.EncodeToString(sums), nil
	}
	sum := sha256.Sum256(sums)
	return hex.EncodeToString(sum[:]), nil
}
