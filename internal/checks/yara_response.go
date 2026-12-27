package checks

import (
	"errors"
	"path/filepath"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/yara"
)

// yaraMatchChecks are the findings that name one YARA rule and one file. They
// are in the response sets, but only yaraRuleMayAct lets one move a file.
var yaraMatchChecks = map[string]bool{
	"yara_match_realtime":  true,
	"yara_match_scheduled": true,
}

// yaraRuleMayAct reports whether a match of this rule may act on the file. It
// is the bar of a realtime signature match, limited to the rules of this
// build: rules from other sources can carry the same metadata, but nobody
// has measured them against clean sites. A missing severity is reported as
// Critical and never acts.
func yaraRuleMayAct(m yara.Match) bool {
	// The content proof covers the file window, never a separately scanned part.
	return m.Part == "" && m.Shipped && m.Meta["severity"] == "critical" && RealtimeQuarantineCategory(m.Meta["category"])
}

// StrongestYARAMatch picks the match a finding of several rules reports and
// acts on, and names the other rules. Matches come in rule order, so the first
// one says nothing about the file.
func StrongestYARAMatch(matches []yara.Match) (best yara.Match, severity alert.Severity, mayQuarantine bool, others []string) {
	rank := func(m yara.Match) int {
		if yaraRuleMayAct(m) {
			return int(alert.Critical) + 1
		}
		return int(yaraMatchSeverity(m.Meta["severity"]))
	}
	pick := 0
	for i := range matches {
		if rank(matches[i]) > rank(matches[pick]) {
			pick = i
		}
	}
	for i := range matches {
		if i != pick {
			others = append(others, matches[i].RuleName)
		}
	}
	best = matches[pick]
	return best, yaraMatchSeverity(best.Meta["severity"]), yaraRuleMayAct(best), others
}

// yaraMatchMayAct applies the rule bar and the stored suppression rules. The
// scheduled scan responds before delivery filters its findings, and the
// realtime path before they reach the store. Rules that cannot be read could
// name this file, so they stop the response.
func yaraMatchMayAct(cfg *config.Config, f alert.Finding) bool {
	if !f.RuleMayQuarantine || f.Severity != alert.Critical || f.ScanCarryForward || f.ScanQuarantineRefusal != "" || f.FilePath == "" || ignoredPath(cfg, f.FilePath) {
		return false
	}
	suppressed, err := state.SuppressedAt(cfg.StatePath, f)
	return err == nil && !suppressed
}

// yaraMatchConfirmed reports whether path still holds the scanned bytes and
// they pass the content proof. An outdated finding so costs no attempt, and
// the file stays open to the other detectors.
func yaraMatchConfirmed(f alert.Finding, path string) bool {
	info, err := osFS.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !yaraSameTarget(f, info) {
		return false
	}
	_, err = signatureContent(f, path, info, nil)
	return err == nil
}

// pinYARAResponse holds the finding's site and parent through capture or
// exchange. It grants no access outside the caller's response policy.
func pinYARAResponse(cfg *config.Config, f alert.Finding, clean bool) (*sitePin, error) {
	if !yaraMatchChecks[f.Check] {
		return nil, nil
	}
	// A new suppression may have arrived while admission waited on disk.
	if cfg != nil && !yaraMatchMayAct(cfg, f) {
		return nil, refuseFileResponse(errors.New("YARA response no longer permitted"))
	}
	if f.Site == nil && !clean {
		return nil, nil
	}
	parent := filepath.Dir(f.FilePath)
	root := parent
	if f.Site != nil {
		root = f.Site.Root
	}
	relative, err := filepath.Rel(root, parent)
	if err != nil || !filepath.IsLocal(relative) {
		return nil, refuseFileResponse(errChangedSinceScan)
	}
	dir, err := safepath.OpenDirNoFollow(root)
	if err != nil {
		return nil, fileResponseSourceError(err)
	}
	pin := &sitePin{root: dir, site: f.Site, declared: func() bool {
		return f.Site == nil || siteStillBound(f.Site)
	}}
	if pin.parent, err = dir.Walk(relative); err != nil {
		pin.close()
		return nil, fileResponseSourceError(err)
	}
	if err = pin.inPlace(f.FilePath); err != nil {
		pin.close()
		return nil, err
	}
	return pin, nil
}
