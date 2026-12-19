package webserver

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/systemdrun"
)

// apacheHandler covers cPanel + plain Apache. cPanel ships `apachectl`
// pointing at the EasyApache binary; plain Apache on Debian/Ubuntu has
// `apache2ctl`. The selector picks the right one at construction.
type apacheHandler struct {
	siteIncluder
	snippetPath  string
	ctlBinary    string // "apachectl" or "apache2ctl"
	unit         string
	reloadAction []string
	cmdRunner    cmdRunner
}

func newApacheHandler(info platform.Info, r cmdRunner) *apacheHandler {
	h := &apacheHandler{cmdRunner: r, unit: "httpd"}
	switch {
	case info.IsCPanel():
		// cPanel always runs EasyApache, conf.d is the canonical drop-in.
		h.siteIncluder = newCPanelSites(r)
		h.snippetPath = "/etc/apache2/conf.d/csm-challenge.conf"
		h.ctlBinary = "apachectl"
		h.reloadAction = []string{"apachectl", "graceful"}
		return h
	case info.IsDebianFamily():
		// Debian/Ubuntu use apache2 + conf-enabled.
		h.snippetPath = "/etc/apache2/conf-enabled/csm-challenge.conf"
		h.ctlBinary = "apache2ctl"
		h.unit = "apache2"
	default:
		// RHEL family without cPanel: httpd + /etc/httpd/conf.d.
		h.snippetPath = "/etc/httpd/conf.d/csm-challenge.conf"
		h.ctlBinary = "apachectl"
	}
	h.reloadAction = []string{"systemctl", "reload", h.unit}
	h.siteIncluder = &plainApacheSites{ctl: h.ctlBinary, runner: r}
	return h
}

func (h *apacheHandler) Kind() string        { return "apache" }
func (h *apacheHandler) SnippetPath() string { return h.snippetPath }
func (h *apacheHandler) Template() string    { return apacheTemplate }

// PostInstallInstructions names the per-site step plain Apache needs: its
// site blocks never apply the server-wide snippet on their own.
func (h *apacheHandler) PostInstallInstructions() string {
	if h.SiteConfigPath() != "" {
		return ""
	}
	return "Apache applies the server-wide challenge rule inside no <VirtualHost> on its own.\n" +
		"Add this line inside every <VirtualHost>, HTTP and HTTPS:\n\n" +
		"    Include " + plainApacheSiteSnippetPath + "\n\n" +
		"Then run: " + h.ctlBinary + " configtest and reload Apache. `csm doctor challenge` warns while a site block lacks it."
}

func (h *apacheHandler) Validate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := h.cmdRunner.Run(ctx, h.ctlBinary, "configtest")
	if err != nil {
		return fmt.Errorf("apache configtest failed: %v\n%s", err, out)
	}
	return nil
}

func (h *apacheHandler) Reload() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := h.cmdRunner.Run(ctx, h.reloadAction[0], h.reloadAction[1:]...)
	if err != nil {
		return fmt.Errorf("apache reload failed: %v\n%s", err, out)
	}
	return nil
}

// ReloadApache gracefully reloads Apache when it is running and its
// configuration passes the test, and reports whether it did.
func ReloadApache(info platform.Info) (bool, error) {
	return reloadApache(info, realCmdRunner{})
}

func reloadApache(info platform.Info, r cmdRunner) (bool, error) {
	h := newApacheHandler(info, r)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := r.Run(ctx, "systemctl", "is-active", h.unit)
	if err != nil {
		// Exit 4 means absent. Exit 3 also covers a unit in transition,
		// whose workers may still have the old PHP settings.
		state := strings.TrimSpace(string(out))
		var exit interface{ ExitCode() int }
		if errors.As(err, &exit) && (exit.ExitCode() == 4 ||
			exit.ExitCode() == 3 && (state == "inactive" || state == "failed")) {
			return false, nil
		}
		return false, fmt.Errorf("systemctl is-active %s: %w\n%s", h.unit, err, state)
	}
	if err := h.Validate(); err != nil {
		return false, err
	}
	if info.IsCPanel() {
		// apachectl graceful would start Apache if it stopped during
		// configtest. Ask systemd to signal only the EasyApache parent.
		h.reloadAction = []string{"systemctl", "kill", "--kill-who=main", "--signal=SIGUSR1", h.unit}
	}
	if err := h.Reload(); err != nil {
		return false, err
	}
	return true, nil
}

// cmdRunner is the injection seam tests use to mock exec. The real
// implementation in realCmdRunner just shells out via os/exec.
type cmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type realCmdRunner struct{}

func (realCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	// #nosec G204 -- name + args come from the installer's static handler
	// definitions (apachectl/apache2ctl/nginx/lswsctrl + verbs). No
	// user-controlled strings reach this path.
	return systemdrun.CombinedOutput(exec.CommandContext(ctx, name, args...))
}
