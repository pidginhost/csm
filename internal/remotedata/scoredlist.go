package remotedata

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/netip"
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

	// Each of the publisher's five classes can occur at most once.
	maxScoredClasses = 5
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
				if err != nil || strconv.FormatUint(n, 10) != f[i] {
					return list, errors.New("invalid scored list version")
				}
				*v = n
			}
			continue
		}
		if f[0] == markRemoved && len(f) == 2 && scoredAddress(f[1]) {
			if n := len(list.Removed); n > 0 && list.Removed[n-1] >= f[1] {
				return list, errors.New("unordered scored list removals")
			}
			list.Removed = append(list.Removed, f[1])
			continue
		}
		to := map[string]*[]ScoredEntry{markEntry: &list.Entries, markAdded: &list.Added, markChanged: &list.Changed}[f[0]]
		if to == nil || len(f) != 5 || !scoredAddress(f[1]) {
			return list, errors.New("invalid scored list record")
		}
		if n := len(*to); n > 0 && (*to)[n-1].IP >= f[1] {
			return list, errors.New("unordered scored list entries")
		}
		score, err := strconv.Atoi(f[2])
		if err != nil || strconv.Itoa(score) != f[2] {
			return list, errors.New("invalid score in scored list")
		}
		// time.Parse silently truncates extra fractional digits.
		seen, err := time.Parse(time.RFC3339Nano, f[3])
		if err != nil || seen.Format(time.RFC3339Nano) != f[3] {
			return list, errors.New("invalid time in scored list")
		}
		if strings.Count(f[4], ",") >= maxScoredClasses {
			return list, errors.New("too many scored list classes")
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
	// A full diff can contain millions of removals. Stream each array
	// straight to the reply, which also counts against worker memory.
	dec := jsontext.NewDecoder(body)
	if start, err := dec.ReadToken(); err != nil || start.Kind() != '{' {
		return nil, errors.New("expected a scored list object")
	}
	var list ScoredList
	versions := map[string]*uint64{"version": &list.Version, "from_version": &list.FromVersion, "to_version": &list.ToVersion}
	marks := map[string]string{"entries": markEntry, "added": markAdded, "changed": markChanged, "removed": markRemoved}
	var out bytes.Buffer
	for dec.PeekKind() != '}' {
		field, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		name := field.String()
		if v := versions[name]; v != nil {
			// The publisher always writes the versions before the arrays.
			if out.Len() != 0 {
				return nil, errors.New("late scored list version")
			}
			if err := json.UnmarshalDecode(dec, v); err != nil {
				return nil, err
			}
			continue
		}
		mark := marks[name]
		if start, err := dec.ReadToken(); err != nil || mark == "" || start.Kind() != '[' {
			return nil, errors.New("invalid scored list group")
		}
		if out.Len() == 0 {
			fmt.Fprintf(&out, "%d %d %d\n", list.Version, list.FromVersion, list.ToVersion)
		}
		previous := ""
		for dec.PeekKind() != ']' {
			var e ScoredEntry
			if mark == markRemoved {
				ip, err := dec.ReadToken()
				if err != nil || ip.Kind() != '"' {
					return nil, errors.New("invalid removed address")
				}
				e.IP = ip.String()
			} else if err := json.UnmarshalDecode(dec, &e, json.RejectUnknownMembers(true)); err != nil {
				return nil, err
			}
			if !scoredAddress(e.IP) || previous >= e.IP {
				return nil, errors.New("invalid or unordered scored list address")
			}
			previous = e.IP
			if mark == markRemoved {
				fmt.Fprintf(&out, "%s %s\n", mark, e.IP)
				continue
			}
			if len(e.Classes) == 0 || len(e.Classes) > maxScoredClasses {
				return nil, errors.New("invalid scored list class count")
			}
			for _, c := range e.Classes {
				if !scoredWord(c) {
					return nil, errors.New("invalid class in scored list")
				}
			}
			if n, _ := fmt.Fprintf(&out, "%s %s %d %s %s\n", mark, e.IP, e.Score, e.LastSeen.Format(time.RFC3339Nano), strings.Join(e.Classes, ",")); n > maxText {
				return nil, ErrTooLarge
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
	}
	if _, err := dec.ReadToken(); err != nil || out.Len() == 0 {
		return nil, errors.New("missing scored list records")
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, errors.New("trailing data after scored list")
	}
	return out.Bytes(), nil
}

func scoredAddress(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Zone() == ""
}

// scoredWord reports whether s fits between the separators of a record.
func scoredWord(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == ',' })
}
