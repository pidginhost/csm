package phar

import (
	"bytes"
	"hash/crc32"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ScanBudget caps additional rule passes, including the time spent splitting.
// The original scan always runs, even if the worker has used the budget.
const ScanBudget = 500 * time.Millisecond

// MemberName recovers the exact name from the quoted wire label.
func (p Part) MemberName() string {
	quoted, ok := strings.CutPrefix(p.Label, "member ")
	if !ok || len(quoted) > 4*maxLabel+2 {
		return ""
	}
	name, err := strconv.Unquote(quoted)
	if err != nil || len(name) > maxLabel || strings.IndexByte(name, 0) >= 0 || memberLabel([]byte(name)) != p.Label {
		return ""
	}
	return name
}

// ValidLabel accepts only the part names that Split can produce.
func ValidLabel(label string) bool {
	switch label {
	case "stub", "file list", "signature":
		return true
	}
	return (Part{Label: label}).MemberName() != ""
}

// Scan combines the original verdict with the first matching part per rule.
// The rule identity is engine-specific. YAML permits duplicate rule names.
// A timeout keeps the whole scan and any matches already found in members.
func Scan[T any, K comparable](data []byte, parts []Part, deadline time.Time,
	scan func([]byte, string) ([]T, error), key func(T) K, label func(*T, string),
) ([]T, error) {
	out, err := scan(data, "")
	if err != nil || len(parts) == 0 {
		return out, err
	}
	whole := len(out)
	index := make(map[K]int, whole)
	for i, m := range out {
		index[key(m)] = i
	}
	located := make(map[K]bool)
	for _, p := range parts {
		if time.Now().After(deadline) {
			return out, nil
		}
		found, err := scan(p.Content(data), filepath.Ext(p.MemberName()))
		if err != nil {
			return nil, err
		}
		for _, m := range found {
			k := key(m)
			if located[k] {
				continue
			}
			located[k] = true
			label(&m, p.Label)
			if i, ok := index[k]; ok {
				out[i] = m
			} else {
				out = append(out, m)
			}
		}
	}
	if whole == 0 || time.Now().After(deadline) || len(data) > MaxUnpacked/2 {
		return out, nil
	}

	// Only dismiss a whole-file hit if it needs multiple independent
	// libraries. Leave the file size, offsets, stub, entry point and manifest
	// in place for each check. A match in a masked copy is never a new hit.
	libs := independentLibraries(data, parts)
	if len(libs) < 2 || len(data) > MaxUnpacked/len(libs) {
		return out, nil
	}
	view := bytes.Clone(data)
	for _, p := range libs {
		clear(view[p.Start:p.End])
	}
	for _, p := range libs {
		if time.Now().After(deadline) {
			return out, nil
		}
		copy(view[p.Start:p.End], data[p.Start:p.End])
		found, err := scan(view, "")
		if err != nil {
			return nil, err
		}
		for _, m := range found {
			located[key(m)] = true
		}
		clear(view[p.Start:p.End])
	}
	if time.Now().After(deadline) {
		return out, nil
	}
	return slices.DeleteFunc(out, func(m T) bool { return !located[key(m)] }), nil
}

// A general PHP program can read the original bytes or combine files at
// runtime. Only a literal mapping and a single, inert entry point prove that
// the other sources are independent. Do not infer this from a halt token.
var (
	launcher     = regexp.MustCompile(`^<\?php\s+Phar::mapPhar\('([a-zA-Z0-9_-]+\.phar)'\);\s+require 'phar://([a-zA-Z0-9_-]+\.phar)/([a-zA-Z0-9_/-]+\.php)';\s+__HALT_COMPILER\(\); \?>\r?\n$`)
	literalEntry = regexp.MustCompile(`^<\?php\s+(?:echo\s+'[a-zA-Z0-9 _.-]*';\s*)?$`)
	sourceName   = regexp.MustCompile(`^([a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+\.php$`)
)

func independentLibraries(data []byte, parts []Part) []Part {
	// A parse worker can supply labels, offsets and decoded content. Never
	// let those alone disprove a match on the caller's original bytes.
	if len(parts) < 6 || len(parts) > MaxMembers+3 || len(data) < 40 ||
		parts[0].Label != "stub" || parts[1].Label != "file list" || parts[len(parts)-1].Label != "signature" {
		return nil
	}
	for _, p := range parts {
		if p.Unpacked != nil {
			return nil
		}
	}
	match := launcher.FindSubmatch(parts[0].Content(data))
	if match == nil || !bytes.Equal(match[1], match[2]) || bytes.Contains(data, []byte("PK\x05\x06")) {
		return nil
	}
	sig := parts[len(parts)-1]
	if sig.Start != len(data)-40 || !bytes.HasSuffix(data, []byte("\x03\x00\x00\x00GBMB")) {
		return nil
	}
	if _, ok := signatureStart(data, flagSigned); !ok {
		return nil
	}

	// Check the simple, uncompressed manifest against the original. No
	// metadata, extra entries, duplicate names or ambiguous paths.
	members := parts[2 : len(parts)-1]
	list := parts[1].Content(data)
	r := reader{data: list}
	if r.length() != len(list)-4 || r.length() != len(members) {
		return nil
	}
	if !r.supportedVersion() || r.uint32() != flagSigned {
		return nil
	}
	alias := r.bytes(r.length())
	if len(alias) != 0 && !bytes.Equal(alias, match[1]) || r.length() != 0 {
		return nil
	}
	seen := map[string]bool{}
	var libs []Part
	for _, p := range members {
		name := p.MemberName()
		body := p.Content(data)
		if seen[name] || !sourceName.MatchString(name) || string(r.bytes(r.length())) != name || int64(r.uint32()) != int64(len(body)) {
			return nil
		}
		seen[name] = true
		r.skip(4) // timestamp
		if int64(r.uint32()) != int64(len(body)) || r.uint32() != crc32.ChecksumIEEE(body) || r.uint32()&^uint32(0o777) != 0 || r.length() != 0 || r.bad {
			return nil
		}
		if name == string(match[3]) {
			if !literalEntry.Match(body) {
				return nil
			}
			continue
		}
		if !bytes.HasPrefix(body, []byte("<?php")) || len(body) < 6 || !bytes.ContainsAny(body[5:6], " \t\r\n") ||
			bytes.ContainsAny(body[5:], "<\x00") || bytes.Contains(body, []byte("?>")) {
			return nil
		}
		libs = append(libs, p)
	}
	if r.pos != len(list) || !seen[string(match[3])] {
		return nil
	}
	return libs
}
