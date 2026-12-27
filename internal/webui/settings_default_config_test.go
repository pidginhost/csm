package webui

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/build/packaging"
	"github.com/pidginhost/csm/internal/config"
)

// The shipped csm.yaml leaves out whole sections the page can set.
func TestEverySettingCanBeWrittenToTheShippedConfig(t *testing.T) {
	values := map[string]any{
		"bool": true, "int": 7, "float": 1.5, "string": "x", "enum": "x",
		"[]string": []any{"x", "y"}, "[]enum": []any{"x", "y"}, "[]int": []any{7, 8},
	}
	var shipped any
	if err := yaml.Unmarshal(packaging.DefaultConfig, &shipped); err != nil {
		t.Fatal(err)
	}
	for _, section := range settingsSections {
		var changes []config.YAMLChange
		for _, field := range section.Fields {
			if field.FileOnly {
				continue
			}
			path := strings.Split(strings.TrimSuffix(section.YAMLPath+"."+field.YAMLPath, "."), ".")
			value, ok := values[field.Type]
			if !ok {
				t.Fatalf("%s: no test value for type %q", field.YAMLPath, field.Type)
			}
			// Adding to a shipped list keeps the comments on its items.
			if list, ok := value.([]any); ok {
				current, _ := settingAt(shipped, path).([]any)
				value = slices.Concat(current, list)
			}
			changes = append(changes, config.YAMLChange{Path: path, Value: value})
		}
		for _, change := range changes {
			checkSettingsEdit(t, []config.YAMLChange{change})
		}
		checkSettingsEdit(t, changes)
	}
}

func settingAt(doc any, path []string) any {
	for _, seg := range path {
		m, _ := doc.(map[string]any)
		doc = m[seg]
	}
	return doc
}

func checkSettingsEdit(t *testing.T, changes []config.YAMLChange) {
	t.Helper()
	if len(changes) == 0 {
		return
	}
	out, err := config.YAMLEdit(packaging.DefaultConfig, changes)
	if err != nil {
		t.Errorf("%v: %v", changes[0].Path, err)
		return
	}
	var doc any
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	for _, change := range changes {
		if got := settingAt(doc, change.Path); !reflect.DeepEqual(got, change.Value) {
			t.Errorf("%v = %v, want %v", change.Path, got, change.Value)
		}
	}
	for line := range strings.Lines(string(packaging.DefaultConfig)) {
		if i := strings.IndexByte(line, '#'); i >= 0 && !strings.Contains(string(out), strings.TrimSpace(line[i:])) {
			t.Errorf("%v: lost comment %q", changes[0].Path, line[i:])
		}
	}
}
