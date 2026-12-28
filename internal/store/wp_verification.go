package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"
)

// WPVerificationResult describes a completed attempt without storing command
// output, which may contain account credentials or arbitrary PHP output.
type WPVerificationResult struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	// Failed inventories retain lists under former names. A successful
	// direct probe can retire those names even in a skipped subtree.
	Aliases [][]byte `json:"aliases,omitempty"`
}

// Completed reports whether an attempt answered for an installation.
// A wp-cli refusal can settle core integrity but cannot list plugins.
func (r WPVerificationResult) Completed(kind string) bool {
	return r.State == "verified" || kind == "core" && (r.State == "modified" || r.State == "not_wordpress")
}

// WPVerificationRecord retains the last result and a bounded failure streak.
type WPVerificationRecord struct {
	WPVerificationResult
	Account    string    `json:"account,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	AttemptAt  time.Time `json:"attempt_at"`
	Failures   int       `json:"failures"`
	// Keep the preceding attempt so overlapping scans can finish out of order
	// without inventing or losing a consecutive failure.
	PreviousAttemptAt time.Time `json:"previous_attempt_at,omitzero"`
	PreviousState     string    `json:"previous_state,omitempty"`
	// AbsentAt fences off attempts from before this installation was removed.
	AbsentAt time.Time `json:"absent_at,omitzero"`
}

type wpVerificationState struct {
	Rows map[string]WPVerificationRecord `json:"rows"`
	// Completed discovery watermarks prevent a late scan from resurrecting
	// installations removed by a newer full or account-scoped discovery.
	Discovery map[string]time.Time `json:"discovery"`
	// An unread subtree keeps its last reliable discovery time. The scope's
	// newer timestamp cannot establish that a pending installation was absent.
	Prior map[string]map[string]time.Time `json:"prior,omitempty"`
	// Unread are the directories that the last completed host discovery could
	// not look into, byte-for-byte.
	Unread [][]byte `json:"unread,omitempty"`
	// Skipped maps folders omitted by a search limit to the site to report.
	// Either path may contain bytes that are not UTF-8.
	Skipped map[string][]byte `json:"skipped,omitempty"`
}

// WPDiscoveryGap identifies one directory discovery could not cover.
// SkippedFrom names the site that hit a limit. Only then can a trailing
// separator exclude the directory itself from the gap.
type WPDiscoveryGap struct {
	Path, SkippedFrom string
}

// Directory returns the key for inventory and history lookups. A read
// failure always holds the directory itself, even with a trailing slash.
func (gap WPDiscoveryGap) Directory() string {
	dir := filepath.Clean(gap.Path)
	if gap.SkippedFrom != "" && strings.HasSuffix(gap.Path, "/") {
		return dir + "/"
	}
	return dir
}

const verificationPrefix = "wp_verification:"

func wpVerificationKey(kind string) ([]byte, error) {
	if kind != "core" && kind != "plugins" {
		return nil, fmt.Errorf("unknown WordPress verification kind %q", kind)
	}
	return []byte(verificationPrefix + kind), nil
}

func readWPVerification(b *bolt.Bucket, key []byte) (wpVerificationState, error) {
	s := wpVerificationState{}
	if data := b.Get(key); data != nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return s, fmt.Errorf("decode WordPress verification state: %w", err)
		}
	}
	if s.Rows == nil {
		s.Rows = make(map[string]WPVerificationRecord)
	}
	if err := decodeWPPaths(s.Rows); err != nil {
		return s, err
	}
	if err := decodeWPPaths(s.Skipped); err != nil {
		return s, err
	}
	for _, dirs := range s.Prior {
		if err := decodeWPPaths(dirs); err != nil {
			return s, err
		}
	}
	if s.Discovery == nil {
		s.Discovery = make(map[string]time.Time)
	}
	return s, nil
}

// JSON replaces invalid bytes in map keys. A quoted path cannot collide
// with an ordinary installation path, which starts with /.
func encodeWPPaths[T any](paths map[string]T) {
	for path, value := range paths {
		if !utf8.ValidString(path) {
			delete(paths, path)
			paths[strconv.Quote(path)] = value
		}
	}
}

func decodeWPPaths[T any](paths map[string]T) error {
	for path, value := range paths {
		if strings.HasPrefix(path, `"`) {
			raw, err := strconv.Unquote(path)
			if err != nil {
				return fmt.Errorf("decode WordPress verification path: %w", err)
			}
			delete(paths, path)
			paths[raw] = value
		}
	}
	return nil
}

// UpdateWPVerification atomically merges one scan's actual attempts. Discovery
// alone never increments failures. Repeated consumers of the same scan share
// at, so they cannot turn one failed attempt into a persistent failure. A
// complete discovery can still have local gaps.
func (db *DB) UpdateWPVerification(kind string, at time.Time, scope string, discovered map[string]string, results map[string]WPVerificationResult, complete bool, gaps ...WPDiscoveryGap) error {
	key, err := wpVerificationKey(kind)
	if err != nil {
		return err
	}
	if at.IsZero() {
		return fmt.Errorf("WordPress verification requires a scan time")
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		s, err := readWPVerification(b, key)
		if err != nil {
			return err
		}
		checkedAliases := make(map[string]bool)
		for path, account := range discovered {
			if scope != "" && account != scope {
				continue
			}
			row, exists := s.Rows[path]
			if !exists {
				row.AbsentAt = s.lastDiscovery(account, path)
			}
			if row.AbsentAt.After(at) || (row.Account != account && row.ObservedAt.After(at)) {
				continue
			}
			if !row.ObservedAt.After(at) {
				row.Account, row.ObservedAt = account, at
			}
			if result, ok := results[path]; ok {
				if attemptErr := row.recordAttempt(at, result); attemptErr != nil {
					return attemptErr
				}
				if row.AttemptAt.Equal(at) && row.Completed(kind) {
					for _, alias := range row.Aliases {
						checkedAliases[string(alias)] = true
					}
				}
			}
			s.Rows[path] = row
		}
		if complete && !s.Discovery[""].After(at) && !s.Discovery[scope].After(at) {
			s.completeDiscovery(at, scope, discovered, gaps, checkedAliases)
		}
		encodeWPPaths(s.Rows)
		encodeWPPaths(s.Skipped)
		for _, dirs := range s.Prior {
			encodeWPPaths(dirs)
		}
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		return b.Put(key, data)
	})
}

// Walk up from the installation to the most specific directory. The number
// of unread siblings is under account control.
func discoveryIn[T any](dirs map[string]T, path string) (T, bool) {
	var zero T
	if len(dirs) == 0 {
		return zero, false
	}
	// A gap below a site has its own discovery time. It covers another
	// such gap and any child, but never the site's own installation.
	for dir := path; ; dir = discoveryParent(dir) {
		if value, ok := dirs[dir]; ok {
			return value, true
		}
		if dir == filepath.Dir(dir) {
			return zero, false
		}
	}
}

func discoveryParent(path string) string {
	if dir, below := strings.CutSuffix(path, "/"); below {
		return dir
	}
	parent := filepath.Dir(path)
	if parent == "/" {
		return parent
	}
	return parent + "/"
}

func (s *wpVerificationState) coveredAt(scope, path string) time.Time {
	if prior, ok := discoveryIn(s.Prior[scope], path); ok {
		return prior
	}
	return s.Discovery[scope]
}

func (s *wpVerificationState) lastDiscovery(account, path string) time.Time {
	host := s.coveredAt("", path)
	if scoped := s.coveredAt(account, path); scoped.After(host) {
		return scoped
	}
	return host
}

func (s *wpVerificationState) completeDiscovery(at time.Time, scope string, discovered map[string]string, gaps []WPDiscoveryGap, checkedAliases map[string]bool) {
	dirs := make(map[string]time.Time, len(gaps))
	if scope == "" {
		s.Unread, s.Skipped = nil, nil
	}
	for _, gap := range gaps {
		dir := gap.Directory()
		dirs[dir] = s.coveredAt(scope, dir)
		if scope != "" {
			continue
		}
		if gap.SkippedFrom == "" {
			s.Unread = append(s.Unread, []byte(dir))
		} else {
			if s.Skipped == nil {
				s.Skipped = make(map[string][]byte)
			}
			s.Skipped[dir] = []byte(gap.SkippedFrom)
		}
	}
	for path, row := range s.Rows {
		if _, found := discovered[path]; found || (scope != "" && row.Account != scope) {
			continue
		}
		if row.ObservedAt.After(at) || s.Discovery[row.Account].After(at) {
			continue
		}
		if _, held := discoveryIn(dirs, path); !held || checkedAliases[path] {
			delete(s.Rows, path)
		}
	}
	// Report every current name, but keep only the outermost gaps for
	// ordering. Otherwise changing child names grow the history forever.
	for dir := range dirs {
		parent := discoveryParent(dir)
		if _, covered := discoveryIn(dirs, parent); parent != dir && covered {
			delete(dirs, dir)
		}
	}
	// A gap can widen from a single site to its entire account. Keep the
	// earlier boundary for any child that was already unread.
	for dir, prior := range s.Prior[scope] {
		if _, held := discoveryIn(dirs, dir); held {
			dirs[dir] = prior
		}
	}
	// A late attempt must not restore a retired alias. The direct probe
	// answered only for the alias itself, so keep its children's cutoff.
	for alias := range checkedAliases {
		if _, held := discoveryIn(dirs, alias); held {
			dirs[alias+"/"] = s.coveredAt(scope, alias+"/")
			dirs[alias] = at
		}
	}
	if len(dirs) == 0 {
		delete(s.Prior, scope)
	} else {
		if s.Prior == nil {
			s.Prior = make(map[string]map[string]time.Time)
		}
		s.Prior[scope] = dirs
	}
	if scope == "" {
		// Only discard account watermarks superseded everywhere on the host.
		oldest := at
		for _, prior := range dirs {
			if prior.Before(oldest) {
				oldest = prior
			}
		}
		for account, prior := range s.Discovery {
			if account != "" && !prior.After(oldest) {
				delete(s.Discovery, account)
				delete(s.Prior, account)
			}
		}
	}
	s.Discovery[scope] = at
}

func (row *WPVerificationRecord) recordAttempt(at time.Time, result WPVerificationResult) error {
	if at.Equal(row.AttemptAt) || !at.After(row.PreviousAttemptAt) {
		return nil
	}
	switch result.State {
	case "verified", "modified", "not_wordpress", "unverified":
	default:
		return fmt.Errorf("invalid WordPress verification result %q", result.State)
	}
	if at.After(row.AttemptAt) {
		row.PreviousAttemptAt, row.PreviousState = row.AttemptAt, row.State
		row.WPVerificationResult, row.AttemptAt = result, at
	} else {
		row.PreviousAttemptAt, row.PreviousState = at, result.State
	}
	row.Failures = 0
	if row.State == "unverified" {
		row.Failures = 1
		if row.PreviousState == "unverified" {
			row.Failures = 2
		}
	}
	return nil
}

// WPVerification reports persisted coverage, returning read errors rather than
// presenting missing evidence as a clean empty inventory.
func (db *DB) WPVerification(kind string) (map[string]WPVerificationRecord, error) {
	key, err := wpVerificationKey(kind)
	if err != nil {
		return nil, err
	}
	var rows map[string]WPVerificationRecord
	err = db.bolt.View(func(tx *bolt.Tx) error {
		s, readErr := readWPVerification(tx.Bucket([]byte("meta")), key)
		rows = s.Rows
		return readErr
	})
	return rows, err
}

// PluginDiscoverySince checks both completed discoveries (including empty
// ones) and sites observed during an interrupted inventory. Equal times
// can belong to distinct account and host attempts in the same scan.
func (db *DB) PluginDiscoverySince(at time.Time) (bool, error) {
	var found bool
	err := db.bolt.View(func(tx *bolt.Tx) error {
		s, err := readWPVerification(tx.Bucket([]byte("meta")), []byte(verificationPrefix+"plugins"))
		if err != nil {
			return err
		}
		for _, discovered := range s.Discovery {
			if !discovered.Before(at) {
				found = true
				return nil
			}
		}
		for _, row := range s.Rows {
			if !row.ObservedAt.Before(at) {
				found = true
				break
			}
		}
		return nil
	})
	return found, err
}

// PluginCoverage describes the discovery behind a cached inventory.
type PluginCoverage struct {
	Unread, Discovered map[string]bool
	Skipped            map[string]string
}

// PluginDiscoveryGaps includes the directories that the last host discovery could
// not look into, and inventories left without verification evidence by a scoped
// one. Read all sets in one snapshot without decoding lists.
func (db *DB) PluginDiscoveryGaps() (PluginCoverage, error) {
	gaps := PluginCoverage{Unread: make(map[string]bool), Skipped: make(map[string]string)}
	err := db.bolt.View(func(tx *bolt.Tx) error {
		s, err := readWPVerification(tx.Bucket([]byte("meta")), []byte(verificationPrefix+"plugins"))
		if err != nil {
			return err
		}
		for _, dir := range s.Unread {
			gaps.Unread[string(dir)] = true
		}
		for dir, site := range s.Skipped {
			gaps.Skipped[dir] = string(site)
		}
		if len(s.Skipped) > 0 {
			gaps.Discovered = make(map[string]bool)
		}
		for path, row := range s.Rows {
			// A direct probe inside a skipped folder counts only if it
			// reached inventory. An older failure is history, not a new
			// read error for the whole account.
			if _, skipped := discoveryIn(s.Skipped, path); skipped {
				if row.AttemptAt.Before(s.Discovery[""]) {
					continue
				}
				gaps.Discovered[path] = true
			}
			if row.State == "verified" {
				if !row.AttemptAt.Before(s.Discovery[""]) {
					for _, alias := range row.Aliases {
						if _, skipped := discoveryIn(s.Skipped, string(alias)); skipped {
							gaps.Discovered[string(alias)] = true
						}
					}
				}
			} else {
				gaps.Unread[path] = true
				for _, alias := range row.Aliases {
					// The site may still be unread after a later discovery
					// retired a former name outside that directory.
					if !s.lastDiscovery(row.Account, string(alias)).After(row.AttemptAt) {
						gaps.Unread[string(alias)] = true
					}
				}
			}
		}
		return tx.Bucket([]byte("plugins:sites")).ForEach(func(k, _ []byte) error {
			if _, known := s.Rows[string(k)]; !known {
				gaps.Unread[string(k)] = true
			}
			return nil
		})
	})
	return gaps, err
}
