package checks

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// AutoCleanHtaccess evaluates each file once and marks the findings so
// delivery cannot repeat an attempt already made by a scan.
func AutoCleanHtaccess(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	return autoCleanHtaccess(cfg, findings, nil, nil, false)
}

// AutoCleanQueuedHtaccess requires evidence of the bytes reported by
// asynchronous producers, including findings parked before a restart.
func AutoCleanQueuedHtaccess(cfg *config.Config, findings []alert.Finding, store *state.Store, rules []state.SuppressionRule) []alert.Finding {
	return autoCleanHtaccess(cfg, findings, store, rules, true)
}

// Apply the same suppression snapshot
// to the triggering finding and every directive the cleaner would remove.
func autoCleanHtaccess(cfg *config.Config, findings []alert.Finding, store *state.Store, rules []state.SuppressionRule, queued bool) []alert.Finding {
	if cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.CleanHtaccess || cfg.ObserveMode() {
		return nil
	}

	// Preserve intake order when different files compete for the last slot.
	var paths []string
	groups := make(map[string][]int)
	for i, f := range findings {
		if f.AutoFileResponseEvaluated || f.ScanCarryForward || (!isHtaccessHardenedFinding(f.Check) && f.Check != RemovedFileRestoredCheck) {
			continue
		}
		path := f.FilePath
		if path == "" {
			path = extractFilePath(f.Message)
		}
		if filepath.Base(path) != ".htaccess" || path != filepath.Clean(path) {
			continue
		}
		if f.Check == RemovedFileRestoredCheck {
			removed, ok := RemovedFileAt(path)
			if !ok || removed.Action != "clean" || removed.RestoreKey() != f.DedupKey {
				continue
			}
			// This response belongs to the cleaner even when quarantine is on.
			findings[i].AutoFileResponseEvaluated = true
		} else if queued && f.ContentSHA256 == "" {
			continue
		}
		if len(rules) != 0 && store.IsSuppressed(f, rules) {
			continue
		}
		if groups[path] == nil {
			paths = append(paths, path)
		}
		groups[path] = append(groups[path], i)
	}

	var actions []alert.Finding
	for _, path := range paths {
		allow := func(check string) bool {
			return len(rules) == 0 || !store.IsSuppressed(alert.Finding{Check: check, FilePath: path}, rules)
		}
		actions = append(actions, autoCleanHtaccessPath(cfg, path, findings, groups[path], allow)...)
	}
	return actions
}

// A scan and the dispatcher can reach the same version while the first
// backup is still in progress. Claim it before reserving response capacity.
// A later write must still be eligible while the first action finishes.
var cleaningHtaccess sync.Map

func autoCleanHtaccessPath(cfg *config.Config, path string, findings []alert.Finding, indices []int, allow func(string) bool) []alert.Finding {
	// Outside-account events must not exhaust the shared unknown-path budget.
	if _, _, known := accountRootOf(path); !known {
		if _, err := sanitizeFixPath(path, effectiveFixRoots(fixHtaccessAllowedRoots)); err != nil {
			return nil
		}
	}
	info, err := osFS.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	// A tenant can replace the name or a parent between the event and
	// dispatch. Never follow a link or block the dispatcher on a FIFO.
	file, err := openAccountConfig(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	content, ok, err := readHtaccessFileBounded(file)
	if err != nil || !ok {
		return nil
	}
	current, err := file.Stat()
	if err != nil || !SameFileVersion(info, current) {
		return nil
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(content))
	var restored RemovedFile
	matched := false
	for _, i := range indices {
		f := findings[i]
		if f.Check == RemovedFileRestoredCheck {
			r, found := RemovedFileAt(path)
			if !found || r.Action != "clean" || r.RestoreKey() != f.DedupKey || r.SHA256 != digest || r.Size != info.Size() {
				continue
			}
			restored = r
		} else if f.ContentSHA256 != "" && f.ContentSHA256 != digest {
			continue
		}
		matched = true
	}
	if !matched {
		return nil
	}
	_, ranges := auditHtaccessPatternsContext(context.Background(), path, content, allow)
	if len(ranges) == 0 {
		return nil
	}
	for _, i := range indices {
		findings[i].AutoFileResponseEvaluated = true
	}
	key := path + "\x00" + fileResponseIdentity(info)
	if _, busy := cleaningHtaccess.LoadOrStore(key, struct{}{}); busy {
		return nil
	}
	defer cleaningHtaccess.Delete(key)
	// The earlier owner may have completed while we audited the pinned
	// descriptor. Recheck the live name before charging another attempt.
	current, err = osFS.Lstat(path)
	if err != nil || !SameFileVersion(info, current) {
		return nil
	}
	var actions []alert.Finding
	paused := runAutoFileResponse(cfg, path, info, func() error {
		if restored.Path != "" {
			if latest, ok := RemovedFileAt(path); !ok || latest != restored {
				return refuseFileResponse(errors.New("restored file evidence changed before response"))
			}
		}
		result := rewriteHtaccess(path, info, content, allow)
		if result.Success {
			actions = append(actions, alert.Finding{
				Severity: alert.Critical, Check: "auto_response", RemediationStatus: "cleaned",
				Message: fmt.Sprintf("AUTO-CLEAN: %s hardened directives removed", path),
				Details: result.Description, Timestamp: time.Now(),
			})
		} else if result.Error != "" && !result.Refused {
			actions = append(actions, alert.Finding{
				Severity: alert.Warning, Check: "auto_response",
				Message: fmt.Sprintf("AUTO-CLEAN failed: %s", path),
				Details: result.Error, Timestamp: time.Now(),
			})
			return errors.New(result.Error)
		}
		return nil
	})
	if paused != nil {
		actions = append(actions, *paused)
	}
	return actions
}
