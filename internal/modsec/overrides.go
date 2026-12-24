package modsec

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/atomicio"
	"golang.org/x/sys/unix"
)

const overridesHeader = "# CSM ModSecurity Rule Overrides\n# Managed by CSM - do not edit manually.\n"

// LockConfig serializes installation, removal and UI changes across processes.
// File locks on the rules themselves would be lost on the first rename.
func LockConfig(path string) (*os.File, error) {
	// #nosec G304 -- parent of the configured ModSecurity file.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	// #nosec G115 -- open file descriptor.
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

// Overrides holds one snapshot for both editing and exact rollback.
type Overrides struct {
	Raw      []byte
	Disabled []int
	other    string
}

// Managed reports whether the file carries CSM's ownership header.
func (o Overrides) Managed() bool { return bytes.HasPrefix(o.Raw, []byte(overridesHeader)) }

// ReadOverrideFile distinguishes a missing file from an unreadable one.
func ReadOverrideFile(path string) (Overrides, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Overrides{}, nil
	}
	if err != nil {
		return Overrides{}, err
	}
	if !info.Mode().IsRegular() {
		return Overrides{}, fmt.Errorf("%s is not a regular overrides file", path)
	}
	// #nosec G304 -- operator-configured ModSecurity overrides.
	data, err := os.ReadFile(path)
	if err != nil {
		return Overrides{}, err
	}
	return ParseOverrides(data)
}

// ParseOverrides separates the disabled CSM rules from unrelated directives.
func ParseOverrides(data []byte) (Overrides, error) {
	o := Overrides{Raw: data}
	seen := make(map[int]bool)
	var other strings.Builder
	for line := range strings.Lines(strings.TrimPrefix(string(data), overridesHeader)) {
		if len(line) > maxModsecLineBytes {
			return Overrides{}, errors.New("ModSecurity override line too long")
		}
		ids, rest, err := splitOverride(line)
		if err != nil {
			return Overrides{}, err
		}
		for _, id := range ids {
			seen[id] = true
		}
		other.WriteString(rest)
	}
	o.other = other.String()
	for id := range seen {
		o.Disabled = append(o.Disabled, id)
	}
	slices.Sort(o.Disabled)
	return o, nil
}

var overrideRange = regexp.MustCompile(`^(\d+)(?:-(\d+))?$`)

// Keep unrelated directives byte-for-byte. Never partially interpret a list
// and then overwrite IDs the editor could not understand.
func splitOverride(line string) ([]int, string, error) {
	fields := strings.Fields(line)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "SecRuleRemoveById") {
		return nil, line, nil
	}
	parts := strings.FieldsFunc(strings.TrimSpace(line)[len(fields[0]):], func(r rune) bool {
		return strings.ContainsRune(" \t,\"'", r)
	})
	var ids []int
	var other []string
	for _, part := range parts {
		m := overrideRange.FindStringSubmatch(part)
		if m == nil {
			return nil, "", errors.New("invalid SecRuleRemoveById list")
		}
		first, err := strconv.Atoi(m[1])
		last := first
		if err == nil && m[2] != "" {
			last, err = strconv.Atoi(m[2])
		}
		if err != nil || first > last {
			return nil, "", errors.New("invalid SecRuleRemoveById range")
		}
		if last < legacyRuleMin || first > legacyRuleMax && last < csmRuleMin || first > csmRuleMax {
			other = append(other, part)
			continue
		}
		if !IsCSMRule(first) || !IsCSMRule(last) || last-first > legacyRuleMax-legacyRuleMin {
			return nil, "", errors.New("SecRuleRemoveById range spans multiple rule sets")
		}
		for id := first; id <= last; id++ {
			ids = append(ids, CanonicalRuleID(id))
		}
	}
	if len(ids) == 0 {
		return nil, line, nil
	}
	rest := ""
	if len(other) > 0 {
		rest = "SecRuleRemoveById " + strings.Join(other, " ") + "\n"
	}
	return ids, rest, nil
}

// Render replaces CSM directives while retaining unrelated content.
func (o Overrides) Render(ids []int) []byte {
	var sb strings.Builder
	sb.WriteString(overridesHeader)
	ids = slices.Clone(ids)
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		fmt.Fprintf(&sb, "SecRuleRemoveById %d\n", id)
	}
	sb.WriteString(o.other)
	return []byte(sb.String())
}

// WriteOverrides creates an overrides file from a complete list of IDs.
func WriteOverrides(path string, disabledIDs []int) error {
	return RestoreOverrides(path, Overrides{}.Render(disabledIDs))
}

func ReadOverrides(path string) ([]int, error) {
	o, err := ReadOverrideFile(path)
	return o.Disabled, err
}

// UpgradeOverrides carries disabled rules over to the next numbering.
func UpgradeOverrides(path string, rules []Rule) error {
	o, err := ReadOverrideFile(path)
	if err != nil || len(o.Disabled) == 0 {
		return err
	}
	next := o.Render(OverrideIDs(rules, o.Disabled))
	if bytes.Equal(o.Raw, next) {
		return nil
	}
	return RestoreOverrides(path, next)
}

func ReadOverridesRaw(path string) []byte {
	// #nosec G304 -- path is operator-configured ModSec overrides file.
	data, _ := os.ReadFile(path)
	return data
}

// ReplaceOverrides refuses to roll back over an edit made during a reload.
func ReplaceOverrides(path string, original, next []byte) error {
	current, err := ReadOverrideFile(path)
	if err != nil {
		return err
	}
	if (current.Raw == nil) != (original == nil) || !bytes.Equal(current.Raw, original) {
		return fmt.Errorf("%s changed during update", path)
	}
	if next == nil {
		return RestoreOverrides(path, nil)
	}
	return atomicio.ReplaceConfig(path, original, next, 0640)
}

func RestoreOverrides(path string, content []byte) error {
	if content == nil {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing overrides during rollback: %w", err)
		}
		return nil
	}
	if err := atomicio.AtomicWrite(path, 0640, content); err != nil {
		return fmt.Errorf("writing overrides tmp: %w", err)
	}
	return nil
}

// HasOverridesInclude ignores comments and similarly named files.
func HasOverridesInclude(data []byte, path string) bool {
	for line := range bytes.Lines(data) {
		fields := strings.Fields(string(line))
		if len(fields) == 2 && (strings.EqualFold(fields[0], "Include") || strings.EqualFold(fields[0], "IncludeOptional")) && strings.Trim(fields[1], "\"'") == path {
			return true
		}
	}
	return false
}

func WithOverridesInclude(data []byte, path string) []byte {
	if HasOverridesInclude(data, path) {
		return data
	}
	return fmt.Appendf(data, "\n# CSM overrides - managed by CSM rule management\nInclude %s\n", path)
}

func EnsureOverridesInclude(rulesFile, overridesFile string) {
	// #nosec G304 -- operator-configured ModSecurity rules file.
	data, err := os.ReadFile(rulesFile)
	if err != nil || EnsureOverrides(overridesFile) != nil {
		return
	}
	if next := WithOverridesInclude(data, overridesFile); len(next) != len(data) {
		_ = atomicio.ReplaceConfig(rulesFile, data, next, 0640)
	}
}

func EnsureOverrides(path string) error {
	o, err := ReadOverrideFile(path)
	if err != nil || o.Raw != nil {
		return err
	}
	return WriteOverrides(path, nil)
}

// ActiveRemovals returns only removal directives. Never copy private comments
// or arbitrary configuration from the overrides file into a public rule file.
func (o Overrides) ActiveRemovals(ids []int) ([]byte, error) {
	var out []byte
	for _, id := range ids {
		out = fmt.Appendf(out, "SecRuleRemoveById %d\n", id)
	}
	for line := range strings.Lines(o.other) {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if !strings.EqualFold(fields[0], "SecRuleRemoveById") {
			return nil, errors.New("move non-removal directives out of the CSM overrides file before renumbering")
		}
		out = append(out, line...)
	}
	return out, nil
}
