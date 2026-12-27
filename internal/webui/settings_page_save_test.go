package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/build/packaging"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integrity"
)

// settingsPageScript loads each section in the real page and prints what a
// save posts: with no edit, and after an edit of one field.
const settingsPageScript = `
const { loadPage, templateBody, SHARED, settle } = require('./pagekit.js');
const replies = JSON.parse(require('node:fs').readFileSync(process.argv[1]));
const list = { sections: Object.values(replies).map(r => r.section), groups: ['Alerting'] };
function edit(page, field) {
    const el = page.document.getElementById('f_' + (field.yaml_path || 'root').replace(/\./g, '_'));
    if (field.type === 'bool' && !field.nullable) el.checked = !el.checked;
    else if (field.type === 'enum') el.value = field.options.find(o => o && o !== el.value);
    else if (field.type === 'int') el.value = String(Number(el.value || field.min || 1) + 1);
    else if (field.type === '[]string') el.value += field.yaml_path === 'ports' ? '\n10465:smtp' : '\n192.0.2.77';
    else return false;
    el.dispatchEvent(new page.window.Event('change', { bubbles: true }));
    return true;
}
(async () => {
    const out = {};
    for (const [id, reply] of Object.entries(replies)) {
        const page = loadPage(templateBody('settings'), SHARED.concat(['settings.js']), { url: 'https://csm.example.test/settings?section=' + id });
        page.document.dispatchEvent(new page.window.Event('DOMContentLoaded'));
        page.respond('/api/v1/settings', 200, list);
        await settle();
        page.respond('/api/v1/settings/' + id, 200, reply);
        await settle();
        const save = page.document.getElementById('settings-save');
        const posted = () => page.requests.filter(r => r.method === 'POST').at(-1);
        save.click();
        await settle();
        const untouched = posted() ? posted().body.changes : {};
        if (posted()) { out[id] = { untouched }; continue; }
        const field = reply.section.fields.find(f => !f.file_only && !f.secret && edit(page, f));
        save.click();
        await settle();
        out[id] = { untouched, field: field ? field.yaml_path : null, edited: posted() ? posted().body.changes : {} };
    }
    process.stdout.write(JSON.stringify(out));
})();
`

type settingsPageSave struct {
	Untouched map[string]json.RawMessage `json:"untouched"`
	Field     *string                    `json:"field"`
	Edited    map[string]json.RawMessage `json:"edited"`
}

// runSettingsPage returns what the page posts for each section reply.
func runSettingsPage(t *testing.T, replies map[string]json.RawMessage) map[string]settingsPageSave {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CSM_REQUIRE_NODE") == "1" {
			t.Fatalf("CSM_REQUIRE_NODE=1 but node is unavailable: %v", err)
		}
		t.Skip("node is not installed; set CSM_REQUIRE_NODE=1 to require it")
	}
	data, err := json.Marshal(replies)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "replies.json")
	if writeErr := os.WriteFile(file, data, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-e", settingsPageScript, file)
	cmd.Dir = filepath.Join("..", "..", "ui")
	cmd.Stderr = os.Stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]settingsPageSave
	if err := json.Unmarshal(stdout, &out); err != nil {
		t.Fatalf("%v: %s", err, stdout)
	}
	return out
}

// newRawSettingsServer serves the YAML exactly as written: the other helpers
// write every default into the file, which hides keys the operator left out.
func newRawSettingsServer(t *testing.T, body string) (*Server, string) {
	t.Helper()
	s, path := newSettingsTestServer(t, "tok", body)
	signRawSettings(t, path, body)
	return s, path
}

func signRawSettings(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := integrity.SignConfigFilePreserving(path, "", ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	config.SetActive(cfg)
}

const sparseSettingsYAML = `hostname: t.example.com
alerts:
  email:
    enabled: true
    to: ["ops@t.example.com"]
    from: csm@t.example.com
    smtp: "127.0.0.1:1"
auto_response:
  enabled: true
  block_ips: true
  verdict_callback:
    enabled: false
integrity:
  binary_hash: ''
  config_hash: ''
  confd_hash: ''
`

func rawSettingsDoc(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "integrity")
	return doc
}

// Editing one field on the page must leave every other key of csm.yaml, and
// every key the operator left out, as it was.
func TestSettingsPageSavesOnlyTheEditedField(t *testing.T) {
	shipped := strings.NewReplacer("SET_HOSTNAME_HERE", "t.example.com", "SET_EMAIL_HERE", "ops@t.example.com",
		`auth_token: ""`, `auth_token: "test-token"`).Replace(string(packaging.DefaultConfig))
	for name, body := range map[string]string{"sparse": sparseSettingsYAML, "shipped": shipped} {
		t.Run(name, func(t *testing.T) {
			s, path := newRawSettingsServer(t, body)
			replies := map[string]json.RawMessage{}
			for _, section := range s.settingsSections() {
				w := httptest.NewRecorder()
				s.apiSettingsGet(w, settingsAuthedReq(http.MethodGet, "/api/v1/settings/"+section.ID, "tok", ""))
				if w.Code != http.StatusOK {
					t.Fatalf("GET %s: %d %s", section.ID, w.Code, w.Body.String())
				}
				replies[section.ID] = json.RawMessage(w.Body.Bytes())
			}
			saves := runSettingsPage(t, replies)
			for _, section := range s.settingsSections() {
				save, ok := saves[section.ID]
				if !ok {
					t.Errorf("%s: the page did not load", section.ID)
					continue
				}
				if len(save.Untouched) != 0 {
					t.Errorf("%s: a save with no edit posted %s", section.ID, mustJSON(t, save.Untouched))
					continue
				}
				if save.Field == nil {
					continue
				}
				if _, sent := save.Edited[*save.Field]; !sent || len(save.Edited) != 1 {
					t.Errorf("%s: an edit of %q posted %s", section.ID, *save.Field, mustJSON(t, save.Edited))
					continue
				}

				signRawSettings(t, path, body)
				before, effectiveBefore := rawSettingsDoc(t, path), config.Active()
				getW := httptest.NewRecorder()
				s.apiSettingsGet(getW, settingsAuthedReq(http.MethodGet, "/api/v1/settings/"+section.ID, "tok", ""))
				req := settingsAuthedReq(http.MethodPost, "/api/v1/settings/"+section.ID, "tok", mustJSON(t, map[string]any{"changes": save.Edited}))
				req.Header.Set("If-Match", getW.Header().Get("ETag"))
				w := httptest.NewRecorder()
				s.apiSettingsPost(w, req)
				if section.ID == "email_av" && w.Code == http.StatusUnprocessableEntity {
					// Whether the clamd socket is acceptable depends on the host.
					continue
				}
				if w.Code != http.StatusOK {
					t.Errorf("%s: POST %d %s", section.ID, w.Code, w.Body.String())
					continue
				}
				field := strings.TrimSuffix(section.YAMLPath+"."+*save.Field, ".")
				after := rawSettingsDoc(t, path)
				if settingAt(after, strings.Split(field, ".")) == nil {
					t.Errorf("%s: %s was not written", section.ID, field)
				}
				dropSetting(before, strings.Split(field, "."))
				dropSetting(after, strings.Split(field, "."))
				if !reflect.DeepEqual(before, after) {
					t.Errorf("%s: an edit of %s changed other keys", section.ID, field)
				}
				effectiveAfter, err := config.Load(path)
				if err != nil {
					t.Fatal(err)
				}
				for _, c := range config.Diff(effectiveBefore, effectiveAfter) {
					if c.Field != field && !strings.HasPrefix(field, c.Field+".") {
						t.Errorf("%s: an edit of %s changed %s", section.ID, field, c.Field)
					}
				}
			}
		})
	}
}

// dropSetting removes a key and the parents left empty by it, so a save that
// had to add a parent compares equal to a file without it.
func dropSetting(doc map[string]any, path []string) {
	if len(path) > 1 {
		child, ok := doc[path[0]].(map[string]any)
		if !ok {
			return
		}
		dropSetting(child, path[1:])
		if len(child) != 0 {
			return
		}
	}
	delete(doc, path[0])
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// An unset tri-state key has a default the page must not draw as "off".
func TestSettingsShowUnsetSafetySwitchesAsUnset(t *testing.T) {
	s, _ := newRawSettingsServer(t, sparseSettingsYAML)
	for _, path := range []string{
		"auto_response/dry_run",
		"auto_response/verdict_callback.require_response_signature",
		"signatures/yara_worker_enabled",
		"advisories/enabled",
	} {
		id, field, _ := strings.Cut(path, "/")
		w := httptest.NewRecorder()
		s.apiSettingsGet(w, settingsAuthedReq(http.MethodGet, "/api/v1/settings/"+id, "tok", ""))
		var reply struct {
			Section SettingsSection `json:"section"`
			Values  map[string]any  `json:"values"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		f := lookupSchemaField(reply.Section, field)
		if f == nil || !f.Nullable {
			t.Errorf("%s is not offered as a tri-state", path)
		}
		value, present := lookupSettingValue(reply.Values, field)
		if !present || value != nil {
			t.Errorf("%s = %v (present %v), want an explicit null", path, value, present)
		}
	}
}

func lookupSettingValue(values map[string]any, dotted string) (any, bool) {
	parts := strings.Split(dotted, ".")
	for _, part := range parts[:len(parts)-1] {
		values, _ = values[part].(map[string]any)
	}
	v, ok := values[parts[len(parts)-1]]
	return v, ok
}
