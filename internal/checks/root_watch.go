package checks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

// Older pollers maintain their own marker, and an explicit baseline on
// those releases replaces everything under _sensitive_file_hash:.
const rootReferencePrefix = "_root_persistence:"
const rootGenerationKey = "_root_persistence:__baseline_complete"

// IsRootPersistence identifies the rows that use the same path and content
// references across backend changes and daemon restarts.
func IsRootPersistence(path string) bool {
	row := watchedRow(path)
	return row != nil && row.since >= 2
}

// RootWatchLink records the link itself and, if another watch already
// covers the rest of the chain, the path that owns the write report.
type RootWatchLink struct {
	Identity string
	Watched  string
	resolved string
	peer     string
}

// RootWatchLinks follows each component before processing a subsequent
// "..". Keep the raw link texts: even a new spelling of the same target
// changes the link. Stop at a watched unit so only it reports edits.
func RootWatchLinks(paths []string) map[string]RootWatchLink {
	return rootWatchLinks(paths, nil)
}

func rootWatchLinks(paths []string, alsoWatched map[string]SensitiveFileState) map[string]RootWatchLink {
	watched := make(map[string]bool, len(paths))
	for _, path := range paths {
		watched[path] = true
	}
	isWatched := func(path string) bool {
		_, known := alsoWatched[path]
		return known || watched[path]
	}
	// The inventory lists top-level units before enabling links, the
	// same order the inode map uses to select the writer's path.
	owners := make(map[string]string)
	links := make(map[string]RootWatchLink)
	for _, path := range paths {
		if !IsRootPersistence(path) {
			continue
		}
		info, err := osFS.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		link := rootWatchLink(path, isWatched)
		if link.resolved != "" {
			if first := owners[link.resolved]; first != "" {
				link.peer = first
			} else {
				owners[link.resolved] = path
			}
		}
		links[path] = link
	}
	return links
}

func rootWatchLink(path string, isWatched func(string) bool) RootWatchLink {
	var chain strings.Builder
	dir := "/"
	separator := func(r rune) bool { return r == '/' }
	pending := strings.FieldsFunc(path, separator)
	hops := 0
	var link RootWatchLink
	unit := classifySensitive(path) == "systemd"
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		next := filepath.Join(dir, name)
		if len(pending) == 0 && next != path && unit && classifySensitive(next) == "systemd" {
			// A dangling enabling link remains the same link while the
			// watched unit is absent. Its return belongs to the unit.
			reached, err := osFS.Stat(path)
			target, targetErr := osFS.Stat(next)
			if isWatched(next) && err == nil && targetErr == nil && os.SameFile(reached, target) ||
				os.IsNotExist(err) && os.IsNotExist(targetErr) {
				link.Watched = next
				break
			}
		}
		info, err := osFS.Lstat(next)
		if err != nil {
			break
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if unit && len(pending) == 0 && info.Mode().IsRegular() {
				if actual, statErr := osFS.Stat(path); statErr == nil && os.SameFile(actual, info) {
					link.resolved = next
				}
			}
			dir = next
			continue
		}
		hops++
		if hops > 40 {
			break
		}
		target, err := osFS.Readlink(next)
		if err != nil {
			break
		}
		chain.WriteString(target)
		chain.WriteByte(0)
		if filepath.IsAbs(target) {
			dir = "/"
		}
		pending = append(strings.FieldsFunc(target, separator), pending...)
	}
	link.Identity = hashBytes([]byte(chain.String()))
	return link
}

// The link chain and the file it names can change independently. Keep a
// full reference for each vendor alias so removing one leaves the others
// able to compare the next version.
func rootPathIdentity(identity string, info os.FileInfo, link RootWatchLink) string {
	if info != nil {
		// Device inodes change at boot. A mask is identified by its link
		// and device type, without opening it.
		if link.Identity != "" && !info.Mode().IsRegular() {
			identity = info.Mode().Type().String()
		}
		identity += fmt.Sprintf("\x00special=%o", info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky))
	}
	return hashBytes([]byte(link.Identity + "\x00" + identity))
}

// RootReferences supplies the last accepted snapshot to either backend.
func RootReferences(st *state.Store) map[string]SensitiveFileState {
	prev := make(map[string]SensitiveFileState)
	if st == nil {
		return prev
	}
	for _, key := range st.RawKeys(rootReferencePrefix) {
		path := strings.TrimPrefix(key, rootReferencePrefix)
		if !filepath.IsAbs(path) || !IsRootPersistence(path) {
			continue
		}
		var snapshot SensitiveFileState
		if raw, ok := st.GetRaw(key); ok && json.Unmarshal([]byte(raw), &snapshot) == nil {
			prev[path] = snapshot
		}
	}
	return prev
}

// SeedRootReferences accepts only previously unseen rows on an upgrade.
// Incomplete scans can already have recorded changes for individual files.
func SeedRootReferences(st *state.Store, prev, cur map[string]SensitiveFileState) {
	generation := 0
	if st != nil {
		raw, _ := st.GetRaw(rootGenerationKey)
		generation, _ = strconv.Atoi(raw)
	}
	for path, current := range cur {
		if _, known := prev[path]; known {
			continue
		}
		if row := watchedRow(path); row != nil && row.since > generation && current.OversizedVersion == "" {
			prev[path] = current
		}
	}
}

// SaveRootReference is called only after delivery or a quiet comparison.
func SaveRootReference(st *state.Store, path string, snapshot SensitiveFileState) {
	if st == nil || !IsRootPersistence(path) {
		return
	}
	key := rootReferencePrefix + path
	if snapshot.PathIdentity == "" {
		st.KeepReference(key)
		return
	}
	if raw, err := json.Marshal(snapshot); err == nil {
		st.SetRaw(key, string(raw))
	}
}

// SaveRootReferences retires missing names only after a complete listing.
// A failed delivery leaves the prior entry in cur for the next comparison.
func SaveRootReferences(st *state.Store, prev, cur map[string]SensitiveFileState, complete bool) {
	if st == nil {
		return
	}
	for path, snapshot := range cur {
		SaveRootReference(st, path, snapshot)
	}
	if !complete {
		return
	}
	for path := range prev {
		if _, ok := cur[path]; !ok && IsRootPersistence(path) {
			st.DeleteRaw(rootReferencePrefix + path)
		}
	}
	st.SetRaw(rootGenerationKey, strconv.Itoa(watchedGeneration))
}

func pollRootPersistence(st *state.Store, paths []string, complete bool, emit func(alert.Finding, string) bool) {
	var present []string
	for _, path := range paths {
		if !IsRootPersistence(path) {
			continue
		}
		if _, err := osFS.Lstat(path); err != nil {
			if !os.IsNotExist(err) {
				complete = false
			}
			continue
		}
		present = append(present, path)
	}
	prev := RootReferences(st)
	cur, contents := NextSensitiveDigests(prev, present)
	SeedRootReferences(st, prev, cur)
	for _, f := range DiffSensitiveWatchset(prev, cur, contents, nil) {
		if !emit(f, cur[f.FilePath].ContentDigest) {
			if old, ok := prev[f.FilePath]; ok {
				cur[f.FilePath] = old
			} else {
				delete(cur, f.FilePath)
			}
		}
	}
	SaveRootReferences(st, prev, cur, complete)
}
