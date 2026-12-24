package modsec

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const overridesHeader = "# CSM ModSecurity Rule Overrides\n# Managed by CSM - do not edit manually.\n"

// WriteOverrides writes the overrides file with SecRuleRemoveById directives.
// Atomic write (tmp + rename). Sorts IDs for deterministic output.
func WriteOverrides(path string, disabledIDs []int) error {
	sort.Ints(disabledIDs)

	var sb strings.Builder
	sb.WriteString(overridesHeader)
	for _, id := range disabledIDs {
		fmt.Fprintf(&sb, "SecRuleRemoveById %d\n", id)
	}

	tmpPath := path + ".tmp"
	// #nosec G306 -- ModSec config files are read by the webserver process
	// (Apache/nginx) which runs as a different user. 0640 lets root write
	// and the webserver group read; world-read stays off.
	if err := os.WriteFile(tmpPath, []byte(sb.String()), 0640); err != nil {
		return fmt.Errorf("writing overrides tmp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("renaming overrides: %w", err)
	}
	return nil
}

// ReadOverrides reads the overrides file and returns the disabled CSM rules by
// their current numbers, sorted.
// Returns empty list (not error) if the file does not exist.
func ReadOverrides(path string) ([]int, error) {
	// #nosec G304 -- path is operator-configured ModSec overrides file.
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var ids []int
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), maxModsecLineBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "SecRuleRemoveById ") {
			idStr := strings.TrimPrefix(line, "SecRuleRemoveById ")
			if id, err := strconv.Atoi(strings.TrimSpace(idStr)); err == nil && IsCSMRule(id) {
				ids = append(ids, CanonicalRuleID(id))
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), scanner.Err()
}

// UpgradeOverrides rewrites the CSM lines of the overrides file for the rules
// about to be installed, so a rule disabled under one number stays disabled
// under the other. Every other line keeps its place after them. It runs before
// the rules change and does nothing for a missing or current file.
func UpgradeOverrides(path string, rules []Rule) error {
	disabled, err := ReadOverrides(path)
	if err != nil || len(disabled) == 0 {
		return err
	}
	// #nosec G304 -- path is the CSM-owned overrides file.
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString(overridesHeader)
	for _, id := range OverrideIDs(rules, disabled) {
		fmt.Fprintf(&sb, "SecRuleRemoveById %d\n", id)
	}
	for line := range strings.Lines(strings.Replace(string(old), overridesHeader, "", 1)) {
		idStr, found := strings.CutPrefix(strings.TrimSpace(line), "SecRuleRemoveById ")
		if id, err := strconv.Atoi(strings.TrimSpace(idStr)); found && err == nil && IsCSMRule(id) {
			continue
		}
		sb.WriteString(line)
	}
	if sb.String() == string(old) {
		return nil
	}
	return RestoreOverrides(path, []byte(sb.String()))
}

// ReadOverridesRaw reads the overrides file content for rollback purposes.
// Returns nil (not error) if the file does not exist.
func ReadOverridesRaw(path string) []byte {
	// #nosec G304 -- path is operator-configured ModSec overrides file.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

// RestoreOverrides writes raw content back to the overrides file (for rollback).
// Uses atomic tmp+rename to prevent partial writes on crash.
func RestoreOverrides(path string, content []byte) error {
	if content == nil {
		// File didn't exist before - remove it
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing overrides during rollback: %w", err)
		}
		return nil
	}
	tmpPath := path + ".tmp"
	// #nosec G306 -- see note in WriteOverrides: webserver-readable ModSec config.
	if err := os.WriteFile(tmpPath, content, 0640); err != nil {
		return fmt.Errorf("writing rollback tmp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("renaming rollback: %w", err)
	}
	return nil
}

// EnsureOverridesInclude appends an Include directive for the overrides file
// to a ModSecurity config file if not already present, and creates an empty
// overrides file if it doesn't exist. Idempotent: re-reads content under the
// write-open to avoid appending duplicate Include directives.
func EnsureOverridesInclude(rulesFile, overridesFile string) {
	// Open for read+write to check-then-append atomically (same fd).
	// #nosec G302 G304 -- webserver-readable ModSec rules file; 0640 means root
	// can write and the webserver group can read. No world read.
	f, err := os.OpenFile(rulesFile, os.O_RDWR|os.O_APPEND, 0640)
	if err != nil {
		return
	}

	data, err := io.ReadAll(f)
	if err != nil {
		_ = f.Close()
		return
	}
	if !strings.Contains(string(data), overridesFile) {
		if _, writeErr := fmt.Fprintf(f, "\n# CSM overrides - managed by CSM rule management\nInclude %s\n", overridesFile); writeErr != nil {
			_ = f.Close()
			return
		}
	}
	// Close error here drops the appended Include directive, leaving the
	// override file unreferenced -- worth surfacing instead of swallowing.
	if closeErr := f.Close(); closeErr != nil {
		log.Printf("modsec: overrides include close failed for %s: %v", rulesFile, closeErr)
	}

	_ = EnsureOverrides(overridesFile)
}

// EnsureOverrides creates an empty overrides file when there is none: the web
// server refuses an Include of a missing file.
func EnsureOverrides(path string) error {
	// #nosec G302 G304 -- see note in WriteOverrides: webserver-readable.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(overridesHeader)
	return errors.Join(err, f.Close())
}
