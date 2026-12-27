package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

var (
	virtualPatchLoadConfig = loadConfigLite
	virtualPatchEUID       = os.Geteuid
	virtualPatchTimeout    = 30 * time.Minute
	virtualPatchScan       = checks.ScanExposedFiles
	virtualPatchApply      = checks.VirtualPatchExposedFindings
)

// runVirtualPatch is the operator-triggered ("manual" mode) entry point for
// virtual-patching web-exposed files. It re-scans document roots to re-confirm
// reachability, then previews (default) or applies (--apply) an .htaccess
// "Require all denied" rule per confirmed exposure. Reversible: originals are
// backed up under the quarantine pre_clean dir.
//
// Usage: csm virtual-patch [--apply]
func runVirtualPatch() {
	if code := runVirtualPatchCommand(os.Args[2:], os.Stderr); code != 0 {
		os.Exit(code)
	}
}

func runVirtualPatchCommand(args []string, stderr io.Writer) int {
	apply := false
	words, _, ok := responseConfigArgs(args)
	if !ok {
		fmt.Fprintln(stderr, "usage: csm virtual-patch [--apply]")
		return 1
	}
	for _, a := range words {
		switch a {
		case "--apply":
			apply = true
		case "-h", "--help":
			_, _ = fmt.Fprint(stderr, "usage: csm virtual-patch [--apply]\n\n"+
				"Re-scan document roots and deny HTTP access to confirmed web-exposed files.\n"+
				"Without --apply it only prints each .htaccess change as a unified diff. Requires\n"+
				"auto_response.virtual_patch_exposed_files to be set to manual or auto.\n")
			return 0
		default:
			fmt.Fprintf(stderr, "unknown flag %q (try --apply)\n", a)
			return 1
		}
	}

	if virtualPatchEUID() != 0 {
		fmt.Fprintln(stderr, "csm virtual-patch must run as root")
		return 1
	}
	cfg := virtualPatchLoadConfig()
	if cfg.VirtualPatchMode() == config.VirtualPatchOff {
		fmt.Fprintln(stderr, "auto_response.virtual_patch_exposed_files is off; set it to manual or auto to use this command")
		return 1
	}

	defer config.SetActive(config.Active())
	config.SetActive(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), virtualPatchTimeout)
	defer cancel()

	fmt.Fprintln(stderr, "Scanning document roots for web-exposed files (this can take several minutes)...")
	findings, left := virtualPatchScan(ctx, cfg)

	// Findings returned before cancellation were individually confirmed by the
	// reachability probe and remain safe to apply. Report the incomplete scan
	// after processing them so operators get both protection and a nonzero exit.
	actions := virtualPatchApply(cfg, findings, apply)

	mode := "PREVIEW (no changes written; pass --apply to enforce)"
	if apply {
		mode = "APPLY"
	}
	if _, err := fmt.Fprintf(stderr, "\n%s: %d web-exposed finding(s), %d action(s)\n", mode, len(findings), len(actions)); err != nil {
		return 1
	}
	applied := 0
	failed := 0
	for _, a := range actions {
		// Paths and previewed content are tenant-controlled.
		if _, err := fmt.Fprint(stderr, checks.TerminalSafe(fmt.Sprintf("  - %s\n%s\n", a.Message, a.Details))); err != nil {
			return 1
		}
		switch {
		case strings.HasPrefix(a.Message, "VIRTUAL-PATCH: denied"):
			applied++
		case strings.HasPrefix(a.Message, "VIRTUAL-PATCH failed:"), strings.HasPrefix(a.Message, "VIRTUAL-PATCH preview failed:"):
			failed++
		}
	}
	if apply && applied > 0 {
		fmt.Fprintln(stderr, "\nRollback records saved under the quarantine pre_clean dir; revert via the quarantine-restore UI/API.")
	}
	if ctx.Err() != nil || len(left) > 0 {
		reason := "too many files or folders, no answer from the web server, no known address or an unreadable path"
		if ctx.Err() != nil {
			reason = ctx.Err().Error()
		}
		fmt.Fprintf(stderr, "\nScan incomplete: %s; confirmed partial results above were still processed.\n", reason)
		if len(left) > 0 {
			fmt.Fprintln(stderr, "Not fully checked:")
		}
		for _, path := range left {
			fmt.Fprintf(stderr, "  - %+q\n", path)
		}
		return 1
	}
	if failed > 0 {
		return 1
	}
	return 0
}
