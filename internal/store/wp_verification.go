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
	// A failed inventory can retain lists under former names. Keep the
	// observed names byte-for-byte, even if a link later changes target.
	Aliases [][]byte `json:"aliases,omitempty"`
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
	// Unread are the directories that the last completed host discovery could
	// not look into, byte-for-byte.
	Unread [][]byte `json:"unread,omitempty"`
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
	for path, row := range s.Rows {
		if strings.HasPrefix(path, `"`) {
			raw, err := strconv.Unquote(path)
			if err != nil {
				return s, fmt.Errorf("decode WordPress verification path: %w", err)
			}
			delete(s.Rows, path)
			s.Rows[raw] = row
		}
	}
	if s.Discovery == nil {
		s.Discovery = make(map[string]time.Time)
	}
	return s, nil
}

// UpdateWPVerification atomically merges one scan's actual attempts. Discovery
// alone never increments failures. Repeated consumers of the same scan share
// at, so they cannot turn one failed attempt into a persistent failure. A
// complete discovery names the directories it could not look into as unread;
// the installations in and below them stay.
func (db *DB) UpdateWPVerification(kind string, at time.Time, scope string, discovered map[string]string, results map[string]WPVerificationResult, complete bool, unread ...string) error {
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
		for path, account := range discovered {
			if scope != "" && account != scope {
				continue
			}
			row, exists := s.Rows[path]
			if !exists {
				row.AbsentAt = s.Discovery[""]
				if s.Discovery[account].After(row.AbsentAt) {
					row.AbsentAt = s.Discovery[account]
				}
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
			}
			s.Rows[path] = row
		}
		if complete && !s.Discovery[""].After(at) && !s.Discovery[scope].After(at) {
			unreadDirs := make(map[string]bool, len(unread))
			for _, dir := range unread {
				unreadDirs[filepath.Clean(dir)] = true
			}
			for path, row := range s.Rows {
				if _, found := discovered[path]; !found && (scope == "" || row.Account == scope) && !row.ObservedAt.After(at) && !inOrBelow(unreadDirs, path) {
					delete(s.Rows, path)
				}
			}
			if scope == "" {
				for account, prior := range s.Discovery {
					if !prior.After(at) {
						delete(s.Discovery, account)
					}
				}
				s.Unread = nil
				for dir := range unreadDirs {
					s.Unread = append(s.Unread, []byte(dir))
				}
			}
			s.Discovery[scope] = at
		}
		// JSON replaces invalid bytes in map keys. A quoted path cannot
		// collide with an ordinary installation path, which starts with /.
		for path, row := range s.Rows {
			if !utf8.ValidString(path) {
				delete(s.Rows, path)
				s.Rows[strconv.Quote(path)] = row
			}
		}
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		return b.Put(key, data)
	})
}

// inOrBelow walks up from path, as accounts decide how many dirs there are.
func inOrBelow(dirs map[string]bool, path string) bool {
	if len(dirs) == 0 {
		return false
	}
	for dir := filepath.Clean(path); !dirs[dir]; dir = filepath.Dir(dir) {
		if dir == filepath.Dir(dir) {
			return false
		}
	}
	return true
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

// UnreadPluginSites includes the directories that the last host discovery could
// not look into, and inventories left without verification evidence by a scoped
// one. Read all sets in one snapshot without decoding lists.
func (db *DB) UnreadPluginSites() (map[string]bool, error) {
	unread := make(map[string]bool)
	err := db.bolt.View(func(tx *bolt.Tx) error {
		s, err := readWPVerification(tx.Bucket([]byte("meta")), []byte(verificationPrefix+"plugins"))
		if err != nil {
			return err
		}
		for _, dir := range s.Unread {
			unread[string(dir)] = true
		}
		for path, row := range s.Rows {
			if row.State != "verified" {
				unread[path] = true
				for _, alias := range row.Aliases {
					unread[string(alias)] = true
				}
			}
		}
		return tx.Bucket([]byte("plugins:sites")).ForEach(func(k, _ []byte) error {
			if _, known := s.Rows[string(k)]; !known {
				unread[string(k)] = true
			}
			return nil
		})
	})
	return unread, err
}
