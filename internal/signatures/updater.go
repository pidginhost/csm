package signatures

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/remotedata"
)

// ErrUpdateRollback marks a signed update refused by rollback protection.
var ErrUpdateRollback = errors.New("signed rules update refused")

// UpdateOptions controls operator-approved exceptions to rollback protection.
type UpdateOptions struct {
	AllowRuleCountDecrease bool
}

// Update downloads the latest rules from the configured URL.
// Validates the downloaded rules before installing.
// A detached ed25519 signature is fetched from url+".sig" and verified
// before the rules are installed.
// Returns the number of rules loaded, or error.
func Update(rulesDir, url, signingKey string, options UpdateOptions) (int, error) {
	if url == "" {
		return 0, fmt.Errorf("no update URL configured (set signatures.update_url in csm.yaml)")
	}
	if err := requireSigningKey(signingKey); err != nil {
		return 0, err
	}

	// Download
	resp, err := get(context.Background(), url, 30*time.Second)
	if err != nil {
		return 0, fmt.Errorf("downloading rules from %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("download failed: HTTP %d from %s", resp.StatusCode, url)
	}

	limit := remotedata.MaxBody(remotedata.KindRules)
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, fmt.Errorf("reading response: %w", err)
	}

	if int64(len(data)) > limit {
		return 0, remotedata.ErrTooLarge
	}

	sig, err := fetchSignature(url + ".sig")
	if err != nil {
		return 0, fmt.Errorf("signature verification required but failed: %w", err)
	}
	if err = VerifySignature(signingKey, data, sig); err != nil {
		return 0, fmt.Errorf("rules signature invalid: %w", err)
	}

	// A worker parses the download. What gets installed is this process's own
	// encoding of the rules it returned: the loader runs as root and must not
	// read the downloaded text either.
	rules, err := remotedata.Rules(context.Background(), bytes.NewReader(data))
	if err != nil {
		return 0, fmt.Errorf("invalid rules file: %w", err)
	}
	data, rf, err := encodeRules(rules)
	if err != nil {
		return 0, fmt.Errorf("invalid rules file: %w", err)
	}

	if err := validateUpdate(rf); err != nil {
		return 0, err
	}

	destPath := filepath.Join(rulesDir, "malware.yml")
	// The daemon rescans every file on the host when a rules file changes on
	// disk, so re-downloading the installed ruleset must not rewrite it, also
	// when a package or an older version installed it in its published form.
	// #nosec G304 -- destPath is under the operator-configured rules dir.
	if installed, err := os.ReadFile(destPath); err == nil && sameRules(installed, data) {
		return len(rf.Rules), nil
	}
	if err := refuseRollback(destPath, rf, options.AllowRuleCountDecrease); err != nil {
		return 0, err
	}

	// Ensure rules directory exists
	if err := os.MkdirAll(rulesDir, 0700); err != nil {
		return 0, fmt.Errorf("creating rules dir: %w", err)
	}

	// Atomic write: write-temp, fsync, rename, dir-fsync. The daemon reloads
	// these rules on the next tick, so a torn write must never be observable.
	if err := atomicio.AtomicWrite(destPath, 0600, data); err != nil {
		return 0, fmt.Errorf("installing rules: %w", err)
	}

	return len(rf.Rules), nil
}

// encodeRules returns the installed form of rules and what the loader reads
// from it.
func encodeRules(rules remotedata.RuleFile) ([]byte, RuleFile, error) {
	data, err := rulesText(rules)
	if err != nil {
		return nil, RuleFile{}, err
	}
	var back remotedata.RuleFile
	if err = yaml.Unmarshal(data, &back); err != nil {
		return nil, RuleFile{}, err
	}
	if !reflect.DeepEqual(back, rules) {
		return nil, RuleFile{}, errors.New("rules change when they are written")
	}
	var rf RuleFile
	err = yaml.Unmarshal(data, &rf)
	return data, rf, err
}

// rulesText writes rules as YAML in JSON style, in ASCII with YAML escapes: the
// YAML library cannot read back all the text it writes itself.
func rulesText(rules remotedata.RuleFile) ([]byte, error) {
	if err := rules.Validate(); err != nil {
		return nil, err
	}
	var out, text bytes.Buffer
	enc := json.NewEncoder(&text)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rules); err != nil {
		return nil, err
	}
	for _, r := range text.String() {
		switch {
		case r < 0x7f:
			out.WriteRune(r)
		case r <= 0xffff:
			fmt.Fprintf(&out, `\u%04x`, r)
		default:
			fmt.Fprintf(&out, `\U%08x`, r)
		}
	}
	if int64(out.Len()) > remotedata.MaxReply(remotedata.KindRules) {
		return nil, remotedata.ErrTooLarge
	}
	return out.Bytes(), nil
}

// sameRules reports whether file holds the rules that encoded, a result of
// encodeRules, holds.
func sameRules(file, encoded []byte) bool {
	var rules remotedata.RuleFile
	if yaml.Unmarshal(file, &rules) != nil {
		return false
	}
	again, err := rulesText(rules)
	return err == nil && bytes.Equal(again, encoded)
}

// refuseRollback rejects a validly signed update that would move the
// installed ruleset backwards: an older version number is a replayed release,
// and a rule count that collapses to under half of what is installed is a
// stale mirror or a truncated publish rather than ordinary churn. Either
// would silently strip detection while reporting a successful update. A
// missing or unparsable installed file gives nothing to compare against and
// is not protected: the signed update is the recovery path out of that state.
func refuseRollback(destPath string, next RuleFile, allowRuleCountDecrease bool) error {
	current, err := os.ReadFile(destPath) // #nosec G304 -- operator-configured rules dir.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading installed rules: %w", err)
	}
	installed, ok := parseInstalledRules(current)
	if !ok {
		return nil
	}
	if next.Version < installed.Version {
		return fmt.Errorf("%w: refusing rules downgrade: update is version %d, installed rules are version %d", ErrUpdateRollback, next.Version, installed.Version)
	}
	if !allowRuleCountDecrease && len(next.Rules)*2 < len(installed.Rules) {
		return fmt.Errorf("%w: refusing rules rollback: update carries %d rules, installed rules carry %d", ErrUpdateRollback, len(next.Rules), len(installed.Rules))
	}
	return nil
}

// parseInstalledRules reports false for an unparsable or empty installed
// file: the states a signed update must be allowed to repair.
func parseInstalledRules(data []byte) (RuleFile, bool) {
	var installed RuleFile
	if yaml.Unmarshal(data, &installed) != nil || len(installed.Rules) == 0 {
		return RuleFile{}, false
	}
	return installed, true
}
