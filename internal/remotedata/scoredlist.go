package remotedata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ScoredEntry is one address of the central abuse database's list.
type ScoredEntry struct {
	IP       string    `json:"ip"`
	Score    int       `json:"score"`
	Classes  []string  `json:"classes"`
	LastSeen time.Time `json:"last_seen"`
}

// ScoredList holds the records of a full list or of a change to one.
type ScoredList struct {
	Version     uint64        `json:"version"`
	FromVersion uint64        `json:"from_version"`
	ToVersion   uint64        `json:"to_version"`
	Entries     []ScoredEntry `json:"entries"`
	Added       []ScoredEntry `json:"added"`
	Changed     []ScoredEntry `json:"changed"`
	Removed     []string      `json:"removed"`
}

// The list travels as a line with the three versions, then one line per
// record that starts with one of these marks.
const (
	markEntry   = "="
	markAdded   = "+"
	markChanged = "~"
	markRemoved = "-"
)

// ReadScoredList reads a list whose signature the caller has checked. Only
// the form of the records is checked here: the caller has to encode them
// again and compare the result with the signed bytes.
func ReadScoredList(ctx context.Context, body io.Reader) (ScoredList, error) {
	var list ScoredList
	err := read(ctx, Request{Kind: KindScoredList}, body, func(reply []byte) error {
		var checkErr error
		list, checkErr = checkScoredList(reply)
		return checkErr
	})
	if err != nil {
		return ScoredList{}, err
	}
	return list, nil
}

func checkScoredList(reply []byte) (ScoredList, error) {
	var list ScoredList
	if !bytes.HasSuffix(reply, []byte("\n")) {
		return list, errors.New("scored list ends inside a record")
	}
	header := true
	for raw := range bytes.Lines(reply) {
		// Even a full IPv6 address, timestamp and all five classes fit.
		// Bound the line before allocating one string per separator.
		if len(raw) > maxText {
			return list, errors.New("oversized scored list record")
		}
		f := strings.Split(strings.TrimSuffix(string(raw), "\n"), " ")
		if header {
			header = false
			if len(f) != 3 {
				return list, errors.New("scored list has no versions")
			}
			for i, v := range []*uint64{&list.Version, &list.FromVersion, &list.ToVersion} {
				n, err := strconv.ParseUint(f[i], 10, 64)
				if err != nil {
					return list, errors.New("invalid scored list version")
				}
				*v = n
			}
			continue
		}
		if f[0] == markRemoved && len(f) == 2 && scoredWord(f[1]) {
			list.Removed = append(list.Removed, f[1])
			continue
		}
		to := map[string]*[]ScoredEntry{markEntry: &list.Entries, markAdded: &list.Added, markChanged: &list.Changed}[f[0]]
		if to == nil || len(f) != 5 || !scoredWord(f[1]) {
			return list, errors.New("invalid scored list record")
		}
		score, err := strconv.Atoi(f[2])
		if err != nil {
			return list, errors.New("invalid score in scored list")
		}
		seen, err := time.Parse(time.RFC3339Nano, f[3])
		if err != nil {
			return list, errors.New("invalid time in scored list")
		}
		classes := strings.Split(f[4], ",")
		for _, c := range classes {
			if !scoredWord(c) {
				return list, errors.New("invalid class in scored list")
			}
		}
		*to = append(*to, ScoredEntry{IP: f[1], Score: score, LastSeen: seen, Classes: classes})
	}
	return list, nil
}

func parseScoredList(_ Request, body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var list ScoredList
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%d %d %d\n", list.Version, list.FromVersion, list.ToVersion)
	for _, group := range []struct {
		mark    string
		entries []ScoredEntry
	}{{markEntry, list.Entries}, {markAdded, list.Added}, {markChanged, list.Changed}} {
		for _, e := range group.entries {
			if !scoredWord(e.IP) || len(e.Classes) == 0 {
				return nil, errors.New("scored list entry without an address or class")
			}
			for _, c := range e.Classes {
				if !scoredWord(c) {
					return nil, errors.New("invalid class in scored list")
				}
			}
			if n, _ := fmt.Fprintf(&out, "%s %s %d %s %s\n", group.mark, e.IP, e.Score, e.LastSeen.Format(time.RFC3339Nano), strings.Join(e.Classes, ",")); n > maxText {
				return nil, ErrTooLarge
			}
		}
	}
	for _, ip := range list.Removed {
		if !scoredWord(ip) || len(ip)+3 > maxText {
			return nil, errors.New("invalid removed address in scored list")
		}
		fmt.Fprintf(&out, "%s %s\n", markRemoved, ip)
	}
	return out.Bytes(), nil
}

// scoredWord reports whether s fits between the separators of a record.
func scoredWord(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == ',' })
}
