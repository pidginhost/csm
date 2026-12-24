package config

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const effectiveDefaultsFile = "testdata/effective_defaults.txt"

var updateEffectiveDefaults = flag.Bool("update-effective-defaults", false, "rewrite "+effectiveDefaultsFile)

// TestEffectiveDefaults records, for every config key, the value the loader
// ends up with when the key is omitted, set to its zero value, set to a
// negative number, null, or an alias of a null. An operator who writes 0,
// false or [] to turn something off depends on that meaning, so a change in
// the recorded file has to be made on purpose.
func TestEffectiveDefaults(t *testing.T) {
	withFTPServer(t, true)
	var out strings.Builder
	out.WriteString("# What the loader makes of each key, per way of writing it. *null is an\n" +
		"# alias of a null. Generated:\n" +
		"# go test ./internal/config -run TestEffectiveDefaults -update-effective-defaults\n" +
		"# Other keys changed by the same line are listed in brackets.\n")

	load := func(body string) (*Config, error) { return LoadBytes([]byte(body)) }
	keys := configKeys("", reflect.TypeOf(Config{}))
	omitted := effectiveValues(t, load, "{}\n")
	mainFile := map[string]string{}
	out.WriteString("\n## main file\n")
	for _, key := range keys {
		mainFile[key.path] = describeKey(load, key, omitted)
		out.WriteString(mainFile[key.path])
	}
	out.WriteString("\n## conf.d fragment, where it differs from the main file\n")
	loadFragment := loadAsFragment(t)
	omittedFragment := effectiveValues(t, loadFragment, "{}\n")
	for _, key := range keys {
		if got := describeKey(loadFragment, key, omittedFragment); got != mainFile[key.path] {
			out.WriteString(got)
		}
	}

	out.WriteString("\n## settings that depend on another setting\n")
	for _, body := range []string{
		"alerts: {audit_log: {file: {enabled: true}}}",
		"alerts: {audit_log: {file: {enabled: true, path: null}}}",
		"alerts: {audit_log: {file: {enabled: true, path: /tmp/audit}}}",
		"alerts: {audit_log: {syslog: {enabled: true}}}",
		"alerts: {audit_log: {syslog: {enabled: true, network: '', facility: ''}}}",
		"alerts: {audit_log: {syslog: {enabled: true, network: tcp, facility: mail}}}",
		"firewall: {passive_ftp_start: 60000}",
		"firewall: {passive_ftp_end: 60000}",
		"email_protection: {antispam: {enabled: true}}",
		"email_protection: {antispam: {enabled: true, reject_score: 0}}",
		"email_protection: {antispam: {enabled: true, tag_score: 0}}",
		"email_protection: {antispam: {enabled: true, rspamd_socket: ''}}",
		"email_protection: {antispam: {enabled: true, learning: {enabled: true}}}",
		"email_protection: {antispam: {enabled: true, learning: {enabled: true, reporter: ''}}}",
		"email_protection: {forward_guard: {enabled: true}}",
		"email_protection: {forward_guard: {enabled: true, quarantine_retention_days: 0}}",
		"firewall: {enabled: true}",
	} {
		fmt.Fprintf(&out, "%s\n  %s\n", body, describeLoad(load, body, "", omitted))
	}
	out.WriteString("\n## the passive FTP range on a host without an FTP server\n")
	withFTPServer(t, false)
	for _, body := range []string{
		"{}",
		"firewall: {passive_ftp_start: null, passive_ftp_end: null}",
		"firewall: {passive_ftp_start: 0}",
		"firewall: {passive_ftp_end: 0}",
		"firewall: {passive_ftp_start: 60000}",
		"firewall: {passive_ftp_end: 60000}",
	} {
		fmt.Fprintf(&out, "%s\n  %s\n", body, describeLoad(load, body, "", omitted))
	}

	if *updateEffectiveDefaults {
		if err := os.WriteFile(effectiveDefaultsFile, []byte(out.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(effectiveDefaultsFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != string(want) {
		gotLines, wantLines := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		at := 0
		for at < len(gotLines) && at < len(wantLines) && gotLines[at] == wantLines[at] {
			at++
		}
		t.Errorf("effective defaults differ from %s, first at line %d:\n got: %s\nwant: %s\nrun with -update-effective-defaults if every difference is meant",
			effectiveDefaultsFile, at+1, strings.Join(gotLines[at:min(at+3, len(gotLines))], "\n      "),
			strings.Join(wantLines[at:min(at+3, len(wantLines))], "\n      "))
	}
}

// loadAsFragment loads body as the only conf.d fragment over an empty main
// file, with the directory name taken out of errors.
func loadAsFragment(t *testing.T) func(string) (*Config, error) {
	dir := t.TempDir()
	return func(body string) (*Config, error) {
		if err := os.WriteFile(filepath.Join(dir, "10-test.yaml"), []byte(body), 0o600); err != nil {
			return nil, err
		}
		cfg, err := LoadBytesWithDir([]byte("{}\n"), dir)
		if err != nil {
			return nil, fmt.Errorf("%s", strings.ReplaceAll(err.Error(), dir, "conf.d"))
		}
		return cfg, nil
	}
}

// describeKey groups the ways of writing key by the value each one loads as.
func describeKey(load func(string) (*Config, error), key configKey, omitted map[string]string) string {
	values := []string{describeOmitted(key.path, omitted)}
	ways := map[string][]string{values[0]: {"omitted"}}
	record := func(way, body string) {
		value := describeLoad(load, body, key.path, omitted)
		if ways[value] == nil {
			values = append(values, value)
		}
		ways[value] = append(ways[value], way)
	}
	for _, written := range key.written {
		record(written, nestedYAML(key.path, written))
	}
	// The alias needs an anchor in the same document.
	if key.path != "hostname" {
		record("*null", "hostname: &unset null\n"+nestedYAML(key.path, "*unset"))
	}
	out := key.path + "\n"
	for _, value := range values {
		out += fmt.Sprintf("  %s -> %s\n", strings.Join(ways[value], ", "), value)
	}
	return out
}

type configKey struct {
	path string
	// written lists the YAML values worth recording for the key's type.
	written []string
}

// configKeys lists every section and key an operator can write under typ.
func configKeys(prefix string, typ reflect.Type) []configKey {
	var keys []configKey
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Tag.Get("yaml") == "-" {
			continue
		}
		path := prefix + yamlFieldName(f)
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		key := configKey{path: path}
		switch ft.Kind() {
		case reflect.Struct, reflect.Map:
			key.written = []string{"{}", "null"}
		case reflect.Slice:
			key.written = []string{"[]", "null"}
		case reflect.Bool:
			key.written = []string{"false", "null"}
		case reflect.String:
			key.written = []string{`""`, "null"}
		case reflect.Int, reflect.Int64, reflect.Float64:
			key.written = []string{"0", "-1", "null"}
			if ft == reflect.TypeOf(time.Duration(0)) {
				key.written = []string{"0s", "-1s", "null"}
			}
		default:
			panic(fmt.Sprintf("%s: no values to try for a %s", path, ft))
		}
		keys = append(keys, key)
		if ft.Kind() == reflect.Struct {
			keys = append(keys, configKeys(path+".", ft)...)
		}
	}
	return keys
}

func nestedYAML(path, value string) string {
	names := strings.Split(path, ".")
	return strings.Join(names, ": {") + ": " + value + strings.Repeat("}", len(names)-1) + "\n"
}

func effectiveValues(t *testing.T, load func(string) (*Config, error), body string) map[string]string {
	t.Helper()
	cfg, err := load(body)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	flattenConfig("", reflect.ValueOf(cfg).Elem(), values)
	return values
}

// flattenConfig records every leaf, keeping an unset list apart from an empty
// one. Fields the loader sets itself appear under their Go name.
func flattenConfig(prefix string, v reflect.Value, values map[string]string) {
	for i := range v.NumField() {
		path, field := prefix+yamlFieldName(v.Type().Field(i)), v.Field(i)
		if field.Kind() == reflect.Pointer && field.Type().Elem().Kind() == reflect.Struct && !field.IsNil() {
			field = field.Elem()
		}
		if field.Kind() == reflect.Struct {
			flattenConfig(path+".", field, values)
			continue
		}
		data, err := json.Marshal(field.Interface())
		if err != nil {
			panic(err)
		}
		values[path] = string(data)
	}
}

func describeLoad(load func(string) (*Config, error), body, key string, omitted map[string]string) string {
	cfg, err := load(body)
	if err != nil {
		return "error " + strings.ReplaceAll(err.Error(), "\n", " ")
	}
	values := map[string]string{}
	flattenConfig("", reflect.ValueOf(cfg).Elem(), values)
	var changed []string
	for path, value := range values {
		if path != key && value != omitted[path] {
			changed = append(changed, path+"="+value)
		}
	}
	slices.Sort(changed)
	out := describeOmitted(key, values)
	if len(changed) > 0 {
		out += " [" + strings.Join(changed, " ") + "]"
	}
	return out
}

func describeOmitted(key string, values map[string]string) string {
	if value, ok := values[key]; ok {
		return value
	}
	return "defaults"
}
