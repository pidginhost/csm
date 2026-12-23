package alert

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/processctx"
)

// These tests keep the shipped Wazuh examples in step with the audit log. The
// examples themselves were run in Wazuh, which is not available to the tests.

func wazuhExampleEvent() AuditEvent {
	return NewAuditEvent("host.example", Finding{
		Severity: Critical, Check: "webshell_realtime", Message: "m", FilePath: "/x", TenantID: "alice",
		SourceIP: "203.0.113.7", Process: &processctx.ProcessContext{PID: 1, Exe: "/bin/sh"},
		Timestamp: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC),
	})
}

func wazuhLevels(critical, high, warning string) map[string]string {
	return map[string]string{Critical.String(): critical, High.String(): high, Warning.String(): warning}
}

func TestWazuh4RulesMatchAuditSchema(t *testing.T) {
	raw, err := os.ReadFile("../../docs/src/examples/wazuh/csm-rules-4.14.xml")
	if err != nil {
		t.Fatal(err)
	}
	var group struct {
		Rules []struct {
			ID     string `xml:"id,attr"`
			Level  string `xml:"level,attr"`
			Parent string `xml:"if_sid"`
			Fields []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:",chardata"`
			} `xml:"field"`
		} `xml:"rule"`
	}
	if err = xml.Unmarshal(raw, &group); err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal(wazuhExampleEvent())
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]any
	if err = json.Unmarshal(row, &event); err != nil {
		t.Fatal(err)
	}
	if len(group.Rules) != 4 {
		t.Fatalf("got %d rules, want the parent and one per severity", len(group.Rules))
	}
	parent, levels := group.Rules[0], map[string]string{}
	for _, field := range parent.Fields {
		value, ok := event[field.Name]
		if !ok {
			t.Errorf("rule %s reads %q, which an audit event does not have", parent.ID, field.Name)
		}
		// "\.+" is Wazuh's own syntax for any text.
		pattern := strings.ReplaceAll(field.Value, `\.+`, `.+`)
		text, isText := value.(string)
		if !isText {
			number, _ := json.Marshal(value)
			text = string(number)
		}
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Errorf("rule %s wants %s = %s, an audit event has %q", parent.ID, field.Name, field.Value, text)
		}
	}
	for _, rule := range group.Rules[1:] {
		if rule.Parent != parent.ID || len(rule.Fields) != 1 || rule.Fields[0].Name != "severity" {
			t.Errorf("rule %s must narrow rule %s by severity alone", rule.ID, parent.ID)
			continue
		}
		levels[strings.Trim(rule.Fields[0].Value, "^$")] = rule.Level
	}
	if want := wazuhLevels("14", "10", "7"); !reflect.DeepEqual(levels, want) {
		t.Errorf("severity levels = %v, want %v", levels, want)
	}
}

func TestWazuh5IntegrationMatchesAuditSchema(t *testing.T) {
	raw, err := os.ReadFile("../../docs/src/examples/wazuh/csm-integration-5.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var example struct {
		Decoder struct {
			Check     string `json:"check"`
			Normalize []struct {
				Map []map[string]string `json:"map"`
			} `json:"normalize"`
		} `json:"decoder"`
		Rules []struct {
			Level     string `json:"level"`
			Detection struct {
				Selection map[string]string `json:"selection"`
			} `json:"detection"`
		} `json:"rules"`
	}
	if err = json.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}

	row, err := json.Marshal(wazuhExampleEvent())
	if err != nil {
		t.Fatal(err)
	}
	literals := regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(example.Decoder.Check, -1)
	if len(literals) != 2 || !strings.HasPrefix(string(row), literals[0][1]) || !strings.Contains(string(row), literals[1][1]) {
		t.Errorf("decoder check %s does not accept an audit row: %s", example.Decoder.Check, row)
	}

	keys := map[string]bool{}
	for prefix, typ := range map[string]reflect.Type{
		"":         reflect.TypeFor[AuditEvent](),
		"process.": reflect.TypeFor[processctx.ProcessContext](),
	} {
		for i := range typ.NumField() {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			keys[prefix+name] = true
		}
	}
	read := map[string]bool{}
	for _, block := range example.Decoder.Normalize {
		for _, entry := range block.Map {
			for _, value := range entry {
				for _, ref := range regexp.MustCompile(`\$_csm\.([a-z_.]+)`).FindAllStringSubmatch(value, -1) {
					read[ref[1]] = true
					if !keys[ref[1]] {
						t.Errorf("decoder reads %q, which an audit event does not have", ref[1])
					}
				}
			}
		}
	}
	for _, key := range []string{"finding_id", "severity", "attack_techniques"} {
		if !read[key] {
			t.Errorf("decoder drops %s", key)
		}
	}

	levels := map[string]string{}
	for _, rule := range example.Rules {
		levels[strings.ToUpper(rule.Detection.Selection["log.level"])] = rule.Level
	}
	if want := wazuhLevels("critical", "high", "medium"); !reflect.DeepEqual(levels, want) {
		t.Errorf("severity levels = %v, want %v", levels, want)
	}
}
