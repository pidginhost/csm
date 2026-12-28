package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/safepath"
)

// realtimePHPChecks are the realtime PHP content checks whose files get the
// scheduled analysis when realtime reports them.
var realtimePHPChecks = map[string]bool{
	"obfuscated_php_realtime":   true,
	"webshell_content_realtime": true,
	"php_dropper_realtime":      true,
}

// RealtimePHPEscalationCandidates selects one finding per file still awaiting a response.
func RealtimePHPEscalationCandidates(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	return FilterRealtimePHPEscalations(cfg, findings, nil)
}

// FilterRealtimePHPEscalations keeps prior responses from the whole batch,
// including refusals. Filter the PHP reports before choosing one per path so
// a repeated alert cannot hide a new detection from another check.
func FilterRealtimePHPEscalations(cfg *config.Config, findings []alert.Finding, filter func([]alert.Finding) []alert.Finding) []alert.Finding {
	if cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.QuarantineFiles || cfg.ObserveMode() {
		return nil
	}
	var rewrites map[string]*alert.Finding
	var responses []*alert.Finding
	var candidates []alert.Finding
	for i, f := range findings {
		if f.FilePath == "" {
			continue
		}
		if !f.FileRewriteAt.IsZero() && !f.ScanCarryForward {
			if rewrites == nil {
				rewrites = make(map[string]*alert.Finding)
			}
			path := filepath.Clean(f.FilePath)
			if prev := rewrites[path]; prev == nil || f.Timestamp.After(prev.Timestamp) {
				rewrites[path] = &findings[i]
			}
		}
		// A signature or YARA match only covers the path if it passed judgment.
		if f.AutoFileResponseEvaluated ||
			(autoQuarantineChecks[f.Check] && f.Check != "signature_match_realtime" && !yaraMatchChecks[f.Check] && f.Severity == alert.Critical) {
			responses = append(responses, &findings[i])
		} else if realtimePHPChecks[f.Check] && f.Severity == alert.Critical {
			f.FilePath = filepath.Clean(f.FilePath)
			candidates = append(candidates, f)
		}
	}
	if filter != nil && len(candidates) != 0 {
		candidates = filter(candidates)
	}
	if len(candidates) == 0 {
		return nil
	}
	// A different check can report a later write while startup holds
	// the batch. Choose after filtering so a repeat cannot win.
	for i := range candidates {
		f := &candidates[i]
		if prev := rewrites[f.FilePath]; prev != nil && !f.ScanCarryForward && f.Timestamp.After(prev.Timestamp) {
			// The output below reuses candidates, so keep a separate copy.
			current := *f
			rewrites[f.FilePath] = &current
		}
	}
	seen := make(map[string]bool)
	for _, response := range responses {
		path := filepath.Clean(response.FilePath)
		if !earlierPHPWrite(response, rewrites[path]) {
			seen[path] = true
		}
	}
	out := candidates[:0]
	for _, f := range candidates {
		if seen[f.FilePath] || f.RealtimeFileResponse != nil && f.RealtimeFileResponse.Load() {
			continue
		}
		if current := rewrites[f.FilePath]; current != nil {
			// Replay loses the response pointer. Even identical bytes
			// can belong to distinct writers across two checks.
			if f.ScanCarryForward || earlierPHPWrite(&f, current) || realtimePHPChecks[current.Check] && f.Timestamp.Before(current.Timestamp) {
				continue
			}
		}
		seen[f.FilePath] = true
		out = append(out, f)
	}
	return out
}

// Keep other responses from the same event even when they arrived first.
// Pending replay has only the digest and the time of the observation.
func earlierPHPWrite(f, current *alert.Finding) bool {
	if current == nil || f.Timestamp.After(current.Timestamp) {
		return false
	}
	if f.RealtimeFileResponse != nil && current.RealtimeFileResponse != nil {
		return f.RealtimeFileResponse != current.RealtimeFileResponse
	}
	if f.ContentSHA256 != "" && current.ContentSHA256 != "" {
		return f.ContentSHA256 != current.ContentSHA256
	}
	return f.Timestamp.Before(current.Timestamp)
}

// EscalateRealtimePHP runs scheduled analysis outside the alert dispatcher.
// Results must re-enter normal dispatch for state and suppression checks.
func EscalateRealtimePHP(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	var out []alert.Finding
	for _, f := range RealtimePHPEscalationCandidates(cfg, findings) {
		if finding, ok := scheduledPHPFinding(f.FilePath); ok {
			finding.RealtimeFileResponse = f.RealtimeFileResponse
			finding.TenantID = f.TenantID
			finding.Domain = f.Domain
			finding.ProcessInfo = f.ProcessInfo
			finding.PID = f.PID
			out = append(out, finding)
		}
	}
	// No wait: these findings lead to a quarantine.
	return dropStockFindings(context.Background(), out, 0)
}

// scheduledPHPFinding analyses path as the scheduled content scan does. The
// open rejects links in every component and does not wait on a FIFO.
// Regular-file I/O can still stall, so callers must run outside dispatch.
func scheduledPHPFinding(path string) (alert.Finding, bool) {
	if !contenttype.IsPHPSourceName(strings.ToLower(filepath.Base(path))) {
		return alert.Finding{}, false
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return alert.Finding{}, false
	}
	target, err := safepath.OpenTarget("/", strings.TrimPrefix(path, "/"), false)
	if err != nil {
		return alert.Finding{}, false
	}
	defer target.Close()
	f, err := target.Parent.OpenFile(target.Name, os.O_RDONLY, 0)
	if err != nil {
		return alert.Finding{}, false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return alert.Finding{}, false
	}
	var result phpAnalysisResult
	digest := ""
	if info.Size() <= contentFingerprintMaxBytes {
		data, readErr := io.ReadAll(io.LimitReader(f, contentFingerprintMaxBytes+1))
		if readErr != nil || int64(len(data)) != info.Size() {
			return alert.Finding{}, false
		}
		result = analyzePHPContentReaderAt(path, bytes.NewReader(data), int64(len(data)))
		digest = fmt.Sprintf("%x", sha256.Sum256(data))
	} else {
		result = analyzePHPContentReaderAt(path, f, info.Size())
	}
	after, err := f.Stat()
	if err != nil || !stillAnalyzed(f, info, after, digest) || target.Check() != nil {
		return alert.Finding{}, false
	}
	current, err := target.Parent.Stat(target.Name)
	if err != nil || !stillAnalyzed(f, info, current, digest) {
		return alert.Finding{}, false
	}
	if !result.readOK || result.severity != alert.Critical {
		return alert.Finding{}, false
	}
	finding := phpContentFinding(path, result, info, digest)
	finding.FileResponseIdentity = fileResponseIdentity(info)
	if finding.FileResponseIdentity == "" {
		return alert.Finding{}, false
	}
	return finding, true
}

// stillAnalyzed reports whether now is the file f with the analyzed content.
// Another version asks for a second look at the content that digest names.
func stillAnalyzed(f *os.File, analyzed, now os.FileInfo, digest string) bool {
	if SameFileVersion(analyzed, now) {
		return true
	}
	return digest != "" && sameFileAndSize(analyzed, now) && scanFileIdentity(f, analyzed) == contentIdentity(analyzed, digest)
}

// The token includes ctime so restoring size and mtime cannot disguise a
// same-inode rewrite. It survives pending replay without publishing inode data.
func fileResponseIdentity(info os.FileInfo) string {
	identity, ok := selfWriteIdentityFromFileInfo(info)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d", identity.Device, identity.Inode,
		identity.ChangeSec, identity.ChangeNsec, info.Size(), info.ModTime().UnixNano(), info.Mode())
}
