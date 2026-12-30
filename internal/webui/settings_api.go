package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/integrity"
	"gopkg.in/yaml.v3"
)

const settingsURLPrefix = "/api/v1/settings/"

type pendingSettingsSection struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

func pendingRestartSections(live, disk *config.Config) []pendingSettingsSection {
	if live == nil || disk == nil {
		return nil
	}

	seen := map[string]struct{}{}
	for _, c := range config.Diff(live, disk) {
		if c.Tag == config.TagSafe {
			continue
		}
		for _, section := range settingsSections {
			if c.Field == section.YAMLPath || strings.HasPrefix(c.Field, section.YAMLPath+".") {
				seen[section.ID] = struct{}{}
				break
			}
		}
	}

	if len(seen) == 0 {
		return nil
	}

	out := make([]pendingSettingsSection, 0, len(seen))
	for _, section := range settingsSections {
		if _, ok := seen[section.ID]; ok {
			out = append(out, pendingSettingsSection{ID: section.ID, Title: section.Title})
		}
	}
	return out
}

func cloneConfigForSettingsApply(src *config.Config) config.Config {
	clone := *src
	if src.Firewall != nil {
		fw := *src.Firewall
		clone.Firewall = &fw
	}
	return clone
}

func copySettingsChangeValues(dst, src *config.Config, section SettingsSection, changes map[string]json.RawMessage) error {
	for key := range changes {
		path := []string{section.YAMLPath}
		if key != "" {
			path = append(path, strings.Split(key, ".")...)
		}
		if err := copyConfigPathValue(dst, src, path); err != nil {
			return err
		}
		if section.YAMLPath == "auto_response" && key == "max_blocks_per_hour" {
			dst.AutoResponse.MaxBlocksPerHourDefaulted = src.AutoResponse.MaxBlocksPerHourDefaulted
		}
	}
	return nil
}

func copyConfigPathValue(dst, src *config.Config, path []string) error {
	dstValue := reflect.ValueOf(dst).Elem()
	srcValue := reflect.ValueOf(src).Elem()
	for i, key := range path {
		if srcValue.Kind() == reflect.Pointer {
			if srcValue.IsNil() {
				return fmt.Errorf("path %v: source element %d is nil", path, i)
			}
			if dstValue.IsNil() {
				dstValue.Set(reflect.New(dstValue.Type().Elem()))
			}
			srcValue = srcValue.Elem()
			dstValue = dstValue.Elem()
		}
		field, ok := fieldByYAMLTag(srcValue.Type(), key)
		if !ok {
			return fmt.Errorf("no yaml field %q under %s", key, strings.Join(path[:i], "."))
		}
		srcValue = srcValue.FieldByIndex(field.Index)
		dstValue = dstValue.FieldByIndex(field.Index)
	}
	dstValue.Set(srcValue)
	return nil
}

func (s *Server) apiSettingsSections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	writeJSON(w, map[string]interface{}{
		"groups":   SectionGroupOrder,
		"sections": s.settingsSections(),
	})
}

func (s *Server) apiSettings(w http.ResponseWriter, r *http.Request) {
	// This prefix serves both GET (read settings) and POST (update); CSRF is
	// enforced only on the mutating POST path.
	switch r.Method {
	case http.MethodGet:
		s.apiSettingsGet(w, r)
	case http.MethodPost:
		s.requireCSRF(http.HandlerFunc(s.apiSettingsPost)).ServeHTTP(w, r)
	default:
		writeJSONError(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) apiSettingsGet(w http.ResponseWriter, r *http.Request) {
	sectionID := strings.TrimPrefix(r.URL.Path, settingsURLPrefix)
	if sectionID == "" || strings.Contains(sectionID, "/") {
		writeJSONError(w, "section required", http.StatusBadRequest)
		return
	}
	if sectionID == "restart" {
		writeJSONError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	section, ok := s.lookupSettingsSection(sectionID)
	if !ok {
		writeJSONError(w, "unknown section", http.StatusNotFound)
		return
	}
	resolveFieldOptions(&section)

	diskBytes, err := os.ReadFile(s.cfg.ConfigFile) // #nosec G304 -- operator-configured config path
	if err != nil {
		writeJSONError(w, "read config: "+err.Error(), http.StatusInternalServerError)
		return
	}
	paths := make([]string, len(section.Fields))
	for i, field := range section.Fields {
		paths[i] = section.YAMLPath
		if field.YAMLPath != "" {
			paths[i] += "." + field.YAMLPath
		}
	}
	mergedBytes, sources, err := config.MergeBytesWithDirTracked(diskBytes, s.cfg.ConfigDir, paths)
	if err != nil {
		writeJSONError(w, "load config: "+err.Error(), http.StatusInternalServerError)
		return
	}
	disk, err := config.LoadBytes(mergedBytes)
	if err != nil {
		writeJSONError(w, "load config: "+err.Error(), http.StatusInternalServerError)
		return
	}
	disk.ConfigFile = s.cfg.ConfigFile
	disk.ConfigDir = s.cfg.ConfigDir

	redacted := config.Redact(disk)
	values, err := extractSectionValues(mergedBytes, redacted, section)
	if err != nil {
		writeJSONError(w, "extract: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// A field this host hides is left out of the values too.
	if full, ok := LookupSettingsSection(sectionID); ok {
		for _, f := range full.Fields {
			if lookupSchemaField(section, f.YAMLPath) == nil {
				removeSettingsValue(values, f.YAMLPath)
			}
		}
	}

	dropInFields, resets := []string{}, []string{}
	for i, field := range section.Fields {
		if sources[paths[i]] != config.NoDropIn {
			dropInFields = append(dropInFields, field.YAMLPath)
		}
		if sources[paths[i]] == config.DropInReset {
			resets = append(resets, field.YAMLPath)
		}
	}

	var pendingFields []string
	var pendingSections []pendingSettingsSection
	if live := config.Active(); live != nil {
		diff := config.Diff(live, disk)
		for _, c := range diff {
			if c.Tag != config.TagSafe && (c.Field == section.YAMLPath || strings.HasPrefix(c.Field, section.YAMLPath+".")) {
				pendingFields = append(pendingFields, c.Field)
			}
		}
		pendingSections = pendingRestartSections(live, disk)
	}

	etag := integrity.HashConfigStableBytes(diskBytes)
	w.Header().Set("ETag", etag)
	writeJSON(w, map[string]interface{}{
		"section":          section,
		"values":           values,
		"etag":             etag,
		"drop_in_fields":   dropInFields,
		"drop_in_resets":   resets,
		"pending_restart":  len(pendingFields) > 0,
		"pending_fields":   pendingFields,
		"pending_sections": pendingSections,
	})
}

func removeSettingsValue(values map[string]interface{}, path string) {
	key, rest, nested := strings.Cut(path, ".")
	if nested {
		child, ok := values[key].(map[string]interface{})
		if !ok {
			return
		}
		removeSettingsValue(child, rest)
		if len(child) != 0 {
			return
		}
	}
	delete(values, key)
}

func extractSectionValues(rawBytes []byte, effectiveCfg *config.Config, section SettingsSection) (map[string]interface{}, error) {
	effective, err := extractSectionEffectiveValues(effectiveCfg, section)
	if err != nil {
		return nil, err
	}
	raw, err := extractSectionRawValues(rawBytes, section)
	if err != nil {
		return nil, err
	}
	values := make(map[string]interface{}, len(effective))
	for k, v := range effective {
		values[k] = v
	}
	overlayNullableState(section, values, raw)
	return values, nil
}

func extractSectionEffectiveValues(cfg *config.Config, section SettingsSection) (map[string]interface{}, error) {
	var wrapper map[string]interface{}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(data, &wrapper); err != nil {
		return nil, err
	}
	raw, ok := wrapper[section.YAMLPath]
	if !ok {
		return map[string]interface{}{}, nil
	}
	if _, isMap := raw.(map[string]interface{}); !isMap {
		return map[string]interface{}{section.YAMLPath: raw}, nil
	}
	return raw.(map[string]interface{}), nil
}

func extractSectionRawValues(rawBytes []byte, section SettingsSection) (map[string]interface{}, error) {
	var wrapper map[string]interface{}
	if err := yaml.Unmarshal(rawBytes, &wrapper); err != nil {
		return nil, err
	}
	raw, ok := wrapper[section.YAMLPath]
	if !ok {
		return map[string]interface{}{}, nil
	}
	if _, isMap := raw.(map[string]interface{}); !isMap {
		return map[string]interface{}{section.YAMLPath: raw}, nil
	}
	return raw.(map[string]interface{}), nil
}

func overlayNullableState(section SettingsSection, values, raw map[string]interface{}) {
	for _, field := range section.Fields {
		if !field.Nullable {
			continue
		}
		parts := strings.Split(field.YAMLPath, ".")
		dst, src := values, raw
		for _, part := range parts[:len(parts)-1] {
			child, ok := dst[part].(map[string]interface{})
			if !ok {
				child = map[string]interface{}{}
				dst[part] = child
			}
			dst = child
			src, _ = src[part].(map[string]interface{})
		}
		leaf := parts[len(parts)-1]
		// Only absence or null needs the raw YAML. Keep the typed boolean
		// for explicit values: YAML "off" otherwise becomes a truthy string.
		if src[leaf] == nil {
			dst[leaf] = nil
		}
	}
}

func (s *Server) apiSettingsPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sectionID := strings.TrimPrefix(r.URL.Path, settingsURLPrefix)
	if sectionID == "" || strings.Contains(sectionID, "/") {
		writeJSONError(w, "section required", http.StatusBadRequest)
		return
	}
	section, ok := s.lookupSettingsSection(sectionID)
	if !ok {
		writeJSONError(w, "unknown section", http.StatusNotFound)
		return
	}

	ifMatch := r.Header.Get("If-Match")
	if ifMatch == "" {
		writeJSONError(w, "If-Match header required", http.StatusBadRequest)
		return
	}

	var body struct {
		Changes map[string]json.RawMessage `json:"changes"`
	}
	if err := decodeJSONBodyLimited(w, r, 256*1024, &body); err != nil {
		writeJSONError(w, "invalid body: "+err.Error(), http.StatusBadRequest)
		return
	}

	configMu := integrity.ConfigWriteMutex()
	configMu.Lock()
	defer configMu.Unlock()
	if s.settingsSaveHook != nil {
		s.settingsSaveHook()
	}
	if rejectConfigWriteDuringRollback(w) {
		return
	}

	diskBytes, err := os.ReadFile(s.cfg.ConfigFile) // #nosec G304 -- operator-supplied config path
	if err != nil {
		writeJSONError(w, "read config: "+err.Error(), http.StatusInternalServerError)
		return
	}
	disk, err := config.LoadBytes(diskBytes)
	if err != nil {
		writeJSONError(w, "parse config: "+err.Error(), http.StatusInternalServerError)
		return
	}
	disk.ConfigFile = s.cfg.ConfigFile
	disk.ConfigDir = s.cfg.ConfigDir
	if integrity.HashConfigStableBytes(diskBytes) != ifMatch {
		writeJSONError(w, "config changed on disk, reload", http.StatusPreconditionFailed)
		return
	}
	if rejectIfConfDirChanged(w, s.cfg.ConfigDir, disk) {
		return
	}
	candidate, ok := s.prepareSettingsCandidate(w, section, diskBytes, disk, body.Changes)
	if !ok {
		return
	}
	clone, edited, warnings := candidate.main, candidate.edited, candidate.warnings
	effectiveDisk, effectiveClone := candidate.effectiveDisk, candidate.effective

	diff := config.Diff(effectiveDisk, effectiveClone)
	var restartFields []string
	for _, c := range diff {
		if c.Tag != config.TagSafe {
			restartFields = append(restartFields, c.Field)
		}
	}

	var liveCandidate *config.Config
	// Repeating a pending edit has no effect on disk. Copying it into the
	// live config could switch a mirror URL before its key and enable flag.
	if len(diff) > 0 && len(restartFields) == 0 {
		if live := config.Active(); live != nil {
			candidate := cloneConfigForSettingsApply(live)
			if err := copySettingsChangeValues(&candidate, effectiveClone, section, body.Changes); err != nil {
				writeJSONError(w, "prepare live config: "+err.Error(), http.StatusInternalServerError)
				return
			}
			liveCandidate = &candidate
		} else {
			candidate := cloneConfigForSettingsApply(effectiveClone)
			liveCandidate = &candidate
		}
		// Pending restart settings remain active in this candidate. A valid
		// disk config can still disable the last channel of a running digest.
		// Check the existing invariants before changing disk or live state.
		liveErrors, _ := splitValidationResults(config.Validate(liveCandidate))
		if len(liveErrors) > 0 {
			for i := range liveErrors {
				liveErrors[i].Message += "; restart to apply pending settings first"
			}
			writeValidationErrors(w, liveErrors)
			return
		}
	}

	if err := integrity.SignAndSavePreserving(s.cfg.ConfigFile, s.cfg.ConfigDir, edited, &clone, disk.Integrity.BinaryHash); err != nil {
		writeJSONError(w, "save: "+err.Error(), http.StatusInternalServerError)
		return
	}

	newETag := clone.Integrity.ConfigHash
	newIntegrity := clone.Integrity
	effectiveClone.Integrity = newIntegrity

	if liveCandidate != nil {
		applySignedIntegrityState(liveCandidate, &clone)
		config.SetActive(liveCandidate)
		if s.configAppliedHook != nil {
			s.configAppliedHook()
		}
	} else if live := config.Active(); live != nil {
		livePatched := *live
		applySignedIntegrityState(&livePatched, &clone)
		config.SetActive(&livePatched)
	}

	applied := []string{}
	for _, c := range diff {
		applied = append(applied, c.Field)
	}

	s.auditLog(r, "settings-save", sectionID, auditDetailsFor(section, body.Changes))

	if restartFields == nil {
		restartFields = []string{}
	}
	if warnings == nil {
		warnings = []fieldError{}
	}
	pending := pendingRestartSections(config.Active(), effectiveClone)
	if pending == nil {
		pending = []pendingSettingsSection{}
	}
	writeOK(w, map[string]interface{}{
		"applied":          applied,
		"requires_restart": restartFields,
		"pending_restart":  len(restartFields) > 0,
		"pending_sections": pending,
		"warnings":         warnings,
		"new_etag":         newETag,
	})
}

// settingsCandidate is a checked section edit, ready to sign and save. main is
// csm.yaml alone; effective is what a daemon start loads, with conf.d merged.
type settingsCandidate struct {
	main          config.Config
	edited        []byte
	effectiveDisk *config.Config
	effective     *config.Config
	warnings      []fieldError
}

// prepareSettingsCandidate applies changes to the main config and validates
// the result merged with conf.d, because the daemon refuses to start on an
// invalid merge. It answers the request itself when it returns false.
func (s *Server) prepareSettingsCandidate(w http.ResponseWriter, section SettingsSection, diskBytes []byte, disk *config.Config, changes map[string]json.RawMessage) (*settingsCandidate, bool) {
	effectiveDisk, err := config.LoadBytesWithDir(diskBytes, s.cfg.ConfigDir)
	if err != nil {
		writeJSONError(w, "load merged config: "+err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	effectiveDisk.ConfigFile = s.cfg.ConfigFile

	clone := cloneConfigForSettingsApply(disk)

	yamlChanges, errs := buildChangeSet(section, &clone, changes)
	if len(errs) > 0 {
		writeValidationErrors(w, errs)
		return nil, false
	}
	// Validate the merged result before the edited YAML goes back through
	// Load. This looks like a duplicate of the check further down, but Load
	// rejects some combinations itself and returns a plain error, which loses
	// the field attribution the dashboard needs to mark the offending input.
	effectiveCandidate := cloneConfigForSettingsApply(effectiveDisk)
	if _, errs := buildChangeSet(section, &effectiveCandidate, changes); len(errs) > 0 {
		writeValidationErrors(w, errs)
		return nil, false
	}
	fieldErrors, _ := splitValidationResults(config.Validate(&effectiveCandidate))
	if len(fieldErrors) > 0 {
		writeValidationErrors(w, fieldErrors)
		return nil, false
	}

	edited, err := config.YAMLEdit(diskBytes, yamlChanges)
	if err != nil {
		writeJSONError(w, "yaml edit: "+err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	if err = adoptDefaults(&clone, edited, section, changes); err != nil {
		writeJSONError(w, "load edited config: "+err.Error(), http.StatusUnprocessableEntity)
		return nil, false
	}
	effectiveClone, err := config.LoadBytesWithDir(edited, s.cfg.ConfigDir)
	if err != nil {
		writeJSONError(w, "load edited merged config: "+err.Error(), http.StatusUnprocessableEntity)
		return nil, false
	}
	effectiveClone.ConfigFile = s.cfg.ConfigFile
	// Drop-ins can replace the entered credential. Validate the actual
	// destination/credential pair before either disk or live config changes.
	rebindErrs, err := credentialRebindErrors(section, effectiveDisk, effectiveClone, changes)
	if err != nil {
		writeJSONError(w, "read merged settings: "+err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	if len(rebindErrs) > 0 {
		writeValidationErrors(w, rebindErrs)
		return nil, false
	}

	validationResults := append(config.Validate(effectiveClone), config.ValidateDeepSection(effectiveClone, section.ID)...)
	fieldErrors, warnings := splitValidationResults(validationResults)
	if len(fieldErrors) > 0 {
		writeValidationErrors(w, fieldErrors)
		return nil, false
	}
	if section.ID == "firewall" {
		localizeValidationFields(warnings, "firewall")
	}
	overridden, err := dropInWarnings(section, &clone, effectiveClone, changes)
	if err != nil {
		writeJSONError(w, "read merged settings: "+err.Error(), http.StatusInternalServerError)
		return nil, false
	}
	warnings = append(warnings, overridden...)
	return &settingsCandidate{
		main:          clone,
		edited:        edited,
		effectiveDisk: effectiveDisk,
		effective:     effectiveClone,
		warnings:      warnings,
	}, true
}

// applySignedIntegrityState keeps the conf.d digest and the main-config
// exemption policy that selected it together when an API save updates only a
// subset of the running config. Pairing a new hash with an older list makes
// the next periodic Verify report a false mismatch.
func applySignedIntegrityState(dst, signedMain *config.Config) {
	dst.Integrity = signedMain.Integrity
	dst.ConfD = signedMain.ConfD
}

// rejectIfConfDirChanged refuses to bless a save when the drop-ins on disk no
// longer match what disk (the main config as last signed) recorded. The
// exemption list of that same on-disk config decides which fragments count.
func rejectIfConfDirChanged(w http.ResponseWriter, confDir string, disk *config.Config) bool {
	currentHash, err := integrity.HashConfDir(confDir, disk.ConfD.IntegrityExempt)
	if err != nil {
		writeJSONError(w, "hash conf.d: "+err.Error(), http.StatusInternalServerError)
		return true
	}
	if currentHash != disk.Integrity.ConfdHash {
		// The code tells the pages that reading the config again cannot help.
		writeJSONStatus(w, http.StatusPreconditionFailed, map[string]string{
			"error": "Files in conf.d changed since the configuration was signed. Review them, run csm rehash, then save again.",
			"code":  "confd_changed",
		})
		return true
	}
	return false
}

type fieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func splitValidationResults(results []config.ValidationResult) (errs []fieldError, warnings []fieldError) {
	for _, v := range results {
		if v.Level == "error" {
			errs = append(errs, fieldError{Field: v.Field, Message: v.Message})
			continue
		}
		if v.Level == "warn" {
			warnings = append(warnings, fieldError{Field: v.Field, Message: v.Message})
		}
	}
	return errs, warnings
}

func localizeValidationFields(results []fieldError, section string) {
	prefix := section + "."
	for i := range results {
		results[i].Field = strings.TrimPrefix(results[i].Field, prefix)
	}
}

// writeValidationErrors answers 422 with the one error message every
// failure carries and the per-field problems next to it.
func writeValidationErrors(w http.ResponseWriter, errs []fieldError) {
	msg := "Invalid values"
	if len(errs) == 1 {
		msg = errs[0].Field + ": " + errs[0].Message
	}
	writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{"error": msg, "errors": errs})
}

const fileOnlyFieldMessage = "Change this in csm.yaml. The web UI cannot set commands, file paths, sockets or environment variable names."

// credentialRebindErrors refuses a URL change that would send the stored
// credential of that URL to a new address unless the same save enters the
// credential again. A credential read from an environment variable cannot be
// re-entered here, so its address can only change in csm.yaml.
func credentialRebindErrors(section SettingsSection, current, candidate *config.Config, changes map[string]json.RawMessage) ([]fieldError, error) {
	var errs []fieldError
	var before, after map[string]interface{}
	for _, field := range section.Fields {
		if field.CredentialField == "" {
			continue
		}
		if before == nil {
			var err error
			before, err = extractSectionEffectiveValues(current, section)
			if err != nil {
				return nil, err
			}
			after, err = extractSectionEffectiveValues(candidate, section)
			if err != nil {
				return nil, err
			}
		}
		if settingsStringAt(before, field.YAMLPath) == settingsStringAt(after, field.YAMLPath) {
			continue
		}
		if env := settingsStringAt(after, field.CredentialEnvField); env != "" {
			errs = append(errs, fieldError{Field: field.YAMLPath, Message: "The credential for this address is read from environment variable " + env + ". Change the address in csm.yaml."})
			continue
		}
		secret := settingsStringAt(after, field.CredentialField)
		if secret == "" {
			continue
		}
		if entered := enteredSecret(changes[field.CredentialField]); entered == "" || entered != secret {
			errs = append(errs, fieldError{Field: field.YAMLPath, Message: "Enter the effective credential again when changing this address. If a conf.d drop-in overrides it, change the address and credential in the configuration files."})
		}
	}
	return errs, nil
}

// dropInWarnings names each changed field that conf.d keeps from taking
// effect: main is csm.yaml alone, effective has the drop-ins merged in.
func dropInWarnings(section SettingsSection, main, effective *config.Config, changes map[string]json.RawMessage) ([]fieldError, error) {
	saved, err := extractSectionEffectiveValues(main, section)
	if err != nil {
		return nil, err
	}
	merged, err := extractSectionEffectiveValues(effective, section)
	if err != nil {
		return nil, err
	}
	var warnings []fieldError
	for _, field := range section.Fields {
		if _, changed := changes[field.YAMLPath]; !changed {
			continue
		}
		path := field.YAMLPath
		if path == "" {
			path = section.YAMLPath
		}
		want, got := settingsValueAt(saved, path), settingsValueAt(merged, path)
		wantList, _ := want.([]interface{})
		gotList, isList := got.([]interface{})
		if !isList {
			if !reflect.DeepEqual(want, got) {
				warnings = append(warnings, fieldError{Field: field.YAMLPath, Message: "A drop-in file in conf.d sets this value, so the change has no effect. Change it there."})
			}
			continue
		}
		// Settings lists hold strings or integers. Index the main list once
		// so a large save does not compare every pair under the write lock.
		seen := make(map[any]bool, len(wantList))
		for _, entry := range wantList {
			seen[entry] = false
		}
		var kept []string
		for _, entry := range gotList {
			if _, known := seen[entry]; !known {
				kept = append(kept, fmt.Sprint(entry))
			}
			seen[entry] = true
		}
		// A null on the list or its parent can discard the saved entries
		// even when a later fragment adds other entries back.
		for _, entry := range wantList {
			if !seen[entry] {
				warnings = append(warnings, fieldError{Field: field.YAMLPath, Message: "A drop-in file in conf.d resets this list. Change it there."})
				break
			}
		}
		if len(kept) == 0 {
			continue
		}
		msg := "A drop-in file in conf.d adds entries that stay in effect. Remove them there."
		if !field.Secret {
			msg = "A drop-in file in conf.d adds " + strings.Join(kept, ", ") + ", which stays in effect. Remove it there."
		}
		warnings = append(warnings, fieldError{Field: field.YAMLPath, Message: msg})
	}
	return warnings, nil
}

// settingsStringAt returns the string at a dotted path inside a section's
// effective values, or "" when the path is absent or not a string.
func settingsStringAt(values map[string]interface{}, dotted string) string {
	s, _ := settingsValueAt(values, dotted).(string)
	return s
}

func settingsValueAt(values map[string]interface{}, dotted string) interface{} {
	var cur interface{} = values
	for _, part := range strings.Split(dotted, ".") {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

// enteredSecret returns a secret the request actually supplies: absent, empty
// and the redaction placeholder all mean "keep the stored value".
func enteredSecret(raw json.RawMessage) string {
	if raw == nil {
		return ""
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil || v == config.RedactedValue || strings.TrimSpace(v) == "" {
		return ""
	}
	return v
}

func buildChangeSet(section SettingsSection, clone *config.Config, changes map[string]json.RawMessage) ([]config.YAMLChange, []fieldError) {
	var out []config.YAMLChange
	var errs []fieldError

	for key, raw := range changes {
		field := lookupSchemaField(section, key)
		if field == nil {
			errs = append(errs, fieldError{Field: key, Message: "unknown field"})
			continue
		}
		if field.FileOnly {
			errs = append(errs, fieldError{Field: key, Message: fileOnlyFieldMessage})
			continue
		}
		if field.Secret {
			var sv string
			if err := json.Unmarshal(raw, &sv); err == nil && sv == config.RedactedValue {
				continue
			}
		}

		if field.Type == "[]enum" {
			if field.OptionsSource == "disabled_check_names" || field.OptionsSource == "check_names" {
				var err error
				raw, err = normaliseDisabledCheckNamesRaw(raw)
				if err != nil {
					errs = append(errs, fieldError{Field: key, Message: "decode: " + err.Error()})
					continue
				}
			}
			if badValues, ok := validateEnumArray(field, raw); !ok {
				for _, bv := range badValues {
					errs = append(errs, fieldError{Field: key, Message: "unknown value: " + bv})
				}
				continue
			}
		}

		if field.Type == "enum" {
			if badValue, ok := validateEnumScalar(field, raw); !ok {
				errs = append(errs, fieldError{Field: key, Message: "unknown value: " + badValue})
				continue
			}
		}

		if field.Type == "[]int" {
			normalised, badValues, perr := normaliseIntArray(field, raw)
			if perr != nil {
				errs = append(errs, fieldError{Field: key, Message: perr.Error()})
				continue
			}
			if len(badValues) > 0 {
				for _, bv := range badValues {
					errs = append(errs, fieldError{Field: key, Message: "invalid value: " + bv})
				}
				continue
			}
			raw = normalised
		}

		if field.Type == "int" {
			if msg := outsideLimits(field, raw); msg != "" {
				errs = append(errs, fieldError{Field: key, Message: msg})
				continue
			}
		}

		// For float fields, coerce JSON string -> JSON number so the downstream
		// json.Unmarshal into *float64 (in applyToClone) succeeds.
		if field.Type == "float" {
			if normalised, ok := coerceFloatRaw(raw); ok {
				raw = normalised
			} else {
				errs = append(errs, fieldError{Field: key, Message: "decode: expected float"})
				continue
			}
		}

		fullPath := section.YAMLPath
		if key != "" {
			fullPath = section.YAMLPath + "." + key
		}
		decoded, err := decodeJSONForYAML(raw, field)
		if err != nil {
			errs = append(errs, fieldError{Field: key, Message: "decode: " + err.Error()})
			continue
		}
		out = append(out, config.YAMLChange{Path: strings.Split(fullPath, "."), Value: decoded})
		if err := applyToClone(clone, strings.Split(fullPath, "."), raw); err != nil {
			errs = append(errs, fieldError{Field: key, Message: err.Error()})
		}
	}
	return out, errs
}

// outsideLimits says why an integer does not fit the field, or "" when it
// does. A value that is not an integer fails later, when it is decoded. Only
// a save asks: a config written before the limits still loads.
func outsideLimits(field *SettingsField, raw json.RawMessage) string {
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil || string(raw) == "null" {
		return ""
	}
	low, high := field.Min != nil && n < *field.Min, field.Max != nil && n > *field.Max
	switch {
	case (low || high) && field.Min != nil && field.Max != nil:
		return fmt.Sprintf("must be between %d and %d", *field.Min, *field.Max)
	case low:
		return fmt.Sprintf("must be at least %d", *field.Min)
	case high:
		return fmt.Sprintf("must be at most %d", *field.Max)
	}
	return ""
}

// adoptDefaults updates cleared fields and defaults that depend on the edit.
// Other fields keep the requested value so the save still notices a wrong rewrite.
func adoptDefaults(clone *config.Config, edited []byte, section SettingsSection, changes map[string]json.RawMessage) error {
	loaded, err := config.LoadBytes(edited)
	if err != nil {
		return err
	}
	if section.YAMLPath == "advisories" && changes["url"] != nil {
		// Changing just the URL can add or remove the implicit project key.
		// The integrity check compares the main file before drop-ins apply.
		clone.Advisories.SigningKey = loaded.Advisories.SigningKey
	}
	cleared := make(map[string]json.RawMessage)
	for key, raw := range changes {
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		list, isList := v.([]any)
		// max_blocks_per_hour also carries whether it came from the default.
		if v == nil || (isList && len(list) == 0) || (!isList && reflect.ValueOf(v).IsZero()) || key == "max_blocks_per_hour" {
			cleared[key] = raw
		}
	}
	return copySettingsChangeValues(clone, loaded, section, cleared)
}

func validateEnumScalar(field *SettingsField, raw json.RawMessage) (bad string, ok bool) {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "(not a string)", false
	}
	resolved := resolvedOptionsForField(field)
	if len(resolved) == 0 {
		return "", true
	}
	for _, opt := range resolved {
		if value == opt {
			return "", true
		}
	}
	return value, false
}

func normaliseDisabledCheckNamesRaw(raw json.RawMessage) (json.RawMessage, error) {
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, fmt.Errorf("expected string array")
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = config.CanonicalCheckName(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

// validateEnumArray checks that raw is a JSON array of strings, each of
// which appears in the field's resolved Options. Returns the slice of
// unknown values and ok=false when any value is out-of-set. An empty
// array is allowed (clears the list). Calls resolveFieldOptions-style
// logic by inspecting OptionsSource + Options directly so validation
// doesn't depend on GET ordering.
func validateEnumArray(field *SettingsField, raw json.RawMessage) (bad []string, ok bool) {
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return []string{"(not a string array)"}, false
	}
	resolved := resolvedOptionsForField(field)
	if len(resolved) == 0 {
		return nil, true
	}
	allowed := make(map[string]struct{}, len(resolved))
	for _, v := range resolved {
		allowed[v] = struct{}{}
	}
	seen := map[string]struct{}{}
	for _, v := range values {
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		if _, okk := allowed[v]; !okk {
			bad = append(bad, v)
		}
	}
	return bad, len(bad) == 0
}

// resolvedOptionsForField returns the flat list of allowed values for a
// []enum field, whether it uses static Options or an OptionsSource. Keeps
// POST-side validation independent of the GET-time mutation.
func resolvedOptionsForField(field *SettingsField) []string {
	tmp := &SettingsField{Type: field.Type, OptionsSource: field.OptionsSource}
	switch field.OptionsSource {
	case "check_names":
		applyCheckNameOptions(tmp)
	case "disabled_check_names":
		// Validation accepts a wider set than the UI dropdown (which lists
		// public finding names only): the scheduler also honors compatibility
		// runner IDs, so rejecting them here would break existing configs.
		return disabledCheckValidationOptions()
	case "geoip_editions":
		applyGeoIPEditionOptions(tmp)
		// A saved list may still name an edition the page no longer offers.
		tmp.Options = append(tmp.Options, geoip.UnreadEditions...)
	}
	if len(tmp.Options) > 0 {
		return tmp.Options
	}
	if len(field.Options) > 0 {
		return field.Options
	}
	return tmp.Options
}

// normaliseIntArray parses raw as a JSON array of integers (or strings that
// parse as integers), enforces field.Min/Max as the per-element bound (default
// 1..65535 for port-list semantics when both are nil), deduplicates, and
// returns a JSON array of distinct ascending integers. Returns the offending
// raw values as badValues when any element is outside the allowed range; the
// parse error path is reserved for malformed JSON.
func normaliseIntArray(field *SettingsField, raw json.RawMessage) (json.RawMessage, []string, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, nil, fmt.Errorf("expected array of ints: %s", err.Error())
	}
	minV := int64(1)
	maxV := int64(65535)
	if field.Min != nil {
		minV = *field.Min
	}
	if field.Max != nil {
		maxV = *field.Max
	}
	seen := make(map[int64]struct{}, len(items))
	out := make([]int64, 0, len(items))
	var bad []string
	for _, item := range items {
		var n int64
		if err := json.Unmarshal(item, &n); err != nil {
			var s string
			if serr := json.Unmarshal(item, &s); serr != nil {
				bad = append(bad, string(item))
				continue
			}
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			parsed, perr := strconv.ParseInt(s, 10, 64)
			if perr != nil {
				bad = append(bad, s)
				continue
			}
			n = parsed
		}
		if n < minV || n > maxV {
			bad = append(bad, strconv.FormatInt(n, 10))
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	if len(bad) > 0 {
		return nil, bad, nil
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, nil, err
	}
	return encoded, nil, nil
}

// coerceFloatRaw returns a JSON-number representation of raw if raw is either
// a JSON number already or a JSON string that parses to float64. The second
// return is false if neither form is valid.
func coerceFloatRaw(raw json.RawMessage) (json.RawMessage, bool) {
	var asNum float64
	if err := json.Unmarshal(raw, &asNum); err == nil {
		b, _ := json.Marshal(asNum)
		return b, true
	}
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil {
		f, err := strconv.ParseFloat(asStr, 64)
		if err != nil {
			return nil, false
		}
		b, _ := json.Marshal(f)
		return b, true
	}
	return nil, false
}

func lookupSchemaField(section SettingsSection, key string) *SettingsField {
	for i := range section.Fields {
		if section.Fields[i].YAMLPath == key {
			return &section.Fields[i]
		}
	}
	return nil
}

func decodeJSONForYAML(raw json.RawMessage, field *SettingsField) (interface{}, error) {
	if string(raw) == "null" {
		if !field.Nullable {
			return nil, fmt.Errorf("null is only allowed for nullable fields")
		}
		return nil, nil
	}
	if field.Type == "float" {
		// Accept either a JSON number or a JSON string containing a number.
		var asNum float64
		if err := json.Unmarshal(raw, &asNum); err == nil {
			return asNum, nil
		}
		var asStr string
		if err := json.Unmarshal(raw, &asStr); err == nil {
			f, perr := strconv.ParseFloat(asStr, 64)
			if perr != nil {
				return nil, fmt.Errorf("not a float: %q", asStr)
			}
			return f, nil
		}
		return nil, fmt.Errorf("expected float, got %s", string(raw))
	}
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return v, nil
}

func applyToClone(cfg *config.Config, path []string, raw json.RawMessage) error {
	v := reflect.ValueOf(cfg).Elem()
	for i, key := range path {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				v.Set(reflect.New(v.Type().Elem()))
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return fmt.Errorf("path %v: element %d is not a struct", path, i)
		}
		field, ok := fieldByYAMLTag(v.Type(), key)
		if !ok {
			return fmt.Errorf("no yaml field %q under %s", key, strings.Join(path[:i], "."))
		}
		v = v.FieldByIndex(field.Index)
	}
	ptr := reflect.New(v.Type())
	if err := json.Unmarshal(raw, ptr.Interface()); err != nil {
		return fmt.Errorf("unmarshal into %s: %w", v.Type(), err)
	}
	v.Set(ptr.Elem())
	return nil
}

func fieldByYAMLTag(t reflect.Type, yamlName string) (reflect.StructField, bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("yaml")
		if tag == "" {
			continue
		}
		name := tag
		if idx := strings.IndexByte(tag, ','); idx >= 0 {
			name = tag[:idx]
		}
		if name == yamlName {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

func auditDetailsFor(section SettingsSection, changes map[string]json.RawMessage) string {
	redacted := make(map[string]interface{}, len(changes))
	for k, raw := range changes {
		if field := lookupSchemaField(section, k); field != nil && field.Secret {
			redacted[k] = "***"
			continue
		}
		var v interface{}
		_ = json.Unmarshal(raw, &v)
		redacted[k] = v
	}
	b, _ := json.Marshal(redacted)
	return string(b)
}

// defaultRestartDaemon is the production implementation. Tests override
// s.restartDaemon with a fake.
func defaultRestartDaemon() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 -- fixed argv, no operator input interpolated.
	cmd := exec.CommandContext(ctx, "systemctl", "restart", "csm")
	return cmd.CombinedOutput()
}

// settingsRestartDelay is how long the restart is deferred after the 202 is
// written, so the acknowledgement reaches the client before systemctl restart
// SIGTERMs this process. Overridden in tests to keep them fast.
var settingsRestartDelay = 250 * time.Millisecond

// apiSettingsRestart handles POST /api/v1/settings/restart. It schedules the
// restart asynchronously and returns 202 immediately: `systemctl restart csm`
// SIGTERMs this very process, so a synchronous restart cannot send a clean
// response -- the call returns "signal: terminated" and the old handler turned
// that into a spurious 500 even though the restart had succeeded. The frontend
// treats 202 as "restart issued" and polls for the daemon to return; a failed
// restart surfaces as the daemon not coming back, and the error is logged
// server-side by scheduleDaemonRestart.
func (s *Server) apiSettingsRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.auditLog(r, "settings-restart", "daemon", "")

	writeOKStatus(w, http.StatusAccepted, map[string]interface{}{
		"started_at_token": s.daemonStartToken(),
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	s.scheduleDaemonRestart(settingsRestartDelay)
}
