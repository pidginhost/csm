package webui

import (
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestSharedEscapeHelperEscapesQuotedAttributes(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`.replace(/"/g, '&quot;')`,
		`.replace(/'/g, '&#39;')`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("runtime missing attribute escaping fragment %q", fragment)
		}
	}
}

func TestSharedFormattingHelpersHandleMissingValues(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`if (bytes == null || (typeof bytes === 'string' && bytes.trim() === '')) return '';`,
		`bytes = Number(bytes);`,
		`if (!Number.isFinite(bytes)) return '';`,
		`if (n == null || (typeof n === 'string' && n.trim() === '')) return '';`,
		`if (!Number.isFinite(v)) return '';`,
		`parts[0] = parts[0].replace(/^(-?)(\d+)/, function(m, sign, digits) { return sign + CSM.groupDigits(digits); });`,
		`CSM.prefs && typeof CSM.prefs.formatDateTime === 'function'`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("runtime missing formatter guard fragment %q", fragment)
		}
	}
}

func TestWebUIToastCallsUseSupportedErrorType(t *testing.T) {
	files := webUISourceFiles(t, "../../ui/static/js/*.js", "../../ui/templates/*.html")
	dangerToast := regexp.MustCompile(`(?s)\b(?:CSM\.)?toast\s*\([^;]*,\s*['"]danger['"]`)
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if dangerToast.Match(src) {
			t.Errorf("%s passes unsupported danger type to CSM.toast; use error", path)
		}
	}
}

func TestToastConvenienceMethodsExist(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/toast.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`['success', 'error', 'warning', 'info'].forEach(function(type) {`,
		`CSM.toast[type] = function(message) {`,
		`CSM.toast(message, type);`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("toast.js missing convenience method fragment %q", fragment)
		}
	}
}

func TestRulesSuppressionCreatedAtUsesSharedDateFormat(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/rules.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if strings.Contains(text, "new Date(s.created_at).toLocaleString()") {
		t.Fatal("rules.js still formats suppression creation dates with browser locale")
	}
	if !strings.Contains(text, "var created = CSM.fmtDate(s.created_at);") {
		t.Fatal("rules.js must format suppression creation dates with CSM.fmtDate")
	}
}

func TestThreatIntelBulkCheckboxUsesCSPCompliantListener(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/threat.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if strings.Contains(text, `onclick="`) {
		t.Fatal("threat.js still renders an inline onclick handler")
	}
	if !strings.Contains(text, `cb.addEventListener('click', function(e) { e.stopPropagation(); });`) {
		t.Fatal("threat.js missing checkbox click stopPropagation listener")
	}
}

func TestIncidentPageRendersCorrelatedIncidentSurface(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/incident.html")
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile("../../ui/static/js/incident.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tmpl), `id="incidents-panel"`) {
		t.Fatal("incident page missing correlated incidents panel")
	}
	if !strings.Contains(string(js), `/api/v1/incidents`) {
		t.Fatal("incident.js does not load correlated incidents API")
	}
	if strings.Contains(string(js), `onclick="`) {
		t.Fatal("incident.js must not render inline onclick handlers")
	}
}

func TestNoInlineEventHandlersAcrossWebUISources(t *testing.T) {
	files := webUISourceFiles(t, "../../ui/static/js/*.js", "../../ui/templates/*.html")
	inlineEvent := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if inlineEvent.Match(src) {
			t.Errorf("%s contains an inline event handler; bind via addEventListener", path)
		}
	}
}

func TestNoInlineStyleAttributesAcrossWebUISources(t *testing.T) {
	files := webUISourceFiles(t, "../../ui/static/js/*.js", "../../ui/templates/*.html")
	inlineStyle := regexp.MustCompile(`(?i)\sstyle\s*=\s*["']`)
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if inlineStyle.Match(src) {
			t.Errorf("%s contains an inline style attribute; move static styles to csm.css", path)
		}
	}
}

func webUISourceFiles(t *testing.T, patterns ...string) []string {
	t.Helper()
	skip := map[string]struct{}{
		"chart.min.js":  {},
		"tabler.min.js": {},
	}
	var out []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) == 0 {
			t.Fatalf("no files matched %s", pattern)
		}
		for _, path := range matches {
			base := filepath.Base(path)
			if _, ok := skip[base]; ok {
				continue
			}
			out = append(out, path)
		}
	}
	if len(out) == 0 {
		t.Fatal("no Web UI source files found")
	}
	return out
}

func sourceHasClass(text, className string) bool {
	classAttr := regexp.MustCompile(`class="([^"]*)"`)
	for _, match := range classAttr.FindAllStringSubmatch(text, -1) {
		for _, field := range strings.Fields(match[1]) {
			if field == className {
				return true
			}
		}
	}
	return false
}

// TestSharedUIPrimitivesPresent asserts the Phase 1 shared CSS classes and JS
// helpers exist. Pages adopt them in later phases; the test stops the
// primitives from drifting away while phases roll out.
func TestSharedUIPrimitivesPresent(t *testing.T) {
	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	wantClasses := []string{
		".csm-page-header",
		".csm-status-strip",
		".csm-queue-item",
		".csm-toolbar",
		".csm-summary-list",
		".csm-truncate-middle",
		".csm-empty",
		".csm-sticky-actions",
		".csm-detail-panel",
		".csm-danger-zone",
		".csm-table-rowcard",
		".csm-table-sticky",
	}
	for _, cls := range wantClasses {
		if !strings.Contains(cssText, cls) {
			t.Errorf("csm.css missing shared primitive %s", cls)
		}
	}
	// Renamed in phase 8 -- catch any straggler that still references the old
	// class so the design system stays canonical.
	if strings.Contains(cssText, ".csm-filter-toolbar") {
		t.Error("csm.css still defines .csm-filter-toolbar; renamed to .csm-toolbar")
	}

	js, err := os.ReadFile("../../ui/static/js/csm-ui.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		"CSM.emptyStateBlock",
		"CSM.detailPanel",
		"CSM.applyProgressBars",
		"CSM.summaryItem",
		"CSM.truncateMiddle",
		"CSM.applyTruncateMiddle",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("csm-ui.js missing helper %s", want)
		}
	}

	tbl, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	tblText := string(tbl)
	for _, want := range []string{
		"clearFilters",
		"_renderEmptyState",
		"mobileRowCard",
		"_applyMobileRowLabels",
		"setAttribute('data-label'",
		"density",
		"countTargetId",
		"perPageSelectId",
		"onRowClick",
		"stickyHeader",
	} {
		if !strings.Contains(tblText, want) {
			t.Errorf("table.js missing extension hook %s", want)
		}
	}
	restoreIdx := strings.Index(tblText, "this._restoreState(opts);")
	if restoreIdx < 0 || !strings.Contains(tblText[restoreIdx:], "this._syncPerPageSelect(opts);") {
		t.Error("table.js must sync per-page select after restoring persisted state")
	}
}

func TestSharedTablePersistsFilterState(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		"tbl._saveState();",
		"filters: filters",
		"state.filters && typeof state.filters === 'object'",
		"this.filterValues[id] = val;",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("table.js missing filter-state persistence fragment %q", want)
		}
	}
}

func TestSharedTableControlsPreferInnerCardBeforeTabPane(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		"var tabPane = this.table.closest('.tab-pane');",
		"var card = this.table.closest('.card');",
		"tabPane.contains(card)",
		"? card : tabPane",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("table.js missing tab-scoped card footer selection fragment %q", want)
		}
	}
}

func TestModsecRuleFiltersTrackToggleState(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/modsec-rules.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		"setRowAttr(id, 'data-status', newEnabled ? 'enabled' : 'disabled')",
		"row.setAttribute('data-status', original ? 'enabled' : 'disabled');",
		"setRowAttr(id, 'data-escalate', escalate ? 'yes' : 'no')",
		"refreshRulesTable();",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("modsec-rules.js missing live filter-state update fragment %q", want)
		}
	}
}

func TestAuditExportDropdownCoversCSVAndJSON(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/audit.html")
	if err != nil {
		t.Fatal(err)
	}
	templateText := string(tmpl)
	for _, want := range []string{
		`data-bs-toggle="dropdown"`,
		`data-export="csv"`,
		`data-export="json"`,
	} {
		if !strings.Contains(templateText, want) {
			t.Errorf("audit.html missing export dropdown hook %q", want)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/audit.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		`function _auditExportRows()`,
		`document.querySelectorAll('[data-export]')`,
		`CSM.exportTable(_auditExportRows(),`,
		`'csm-audit'`,
		`admin_ip`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("audit.js missing export handler fragment %q", want)
		}
	}
}

// TestSidebarNavCoversEveryVisiblePage asserts the sidebar exposes every
// page that is part of the operator workflow. /history and /account are
// reached from deep links and are intentionally not in the sidebar; if
// you remove a page from the sidebar that is not on this allow-list, add
// it back or document the removal.
func TestSidebarNavCoversEveryVisiblePage(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)

	wantHrefs := []string{
		"/dashboard",
		"/incident",
		"/findings",
		"/firewall",
		"/quarantine",
		"/cleanup-history",
		"/email",
		"/modsec",
		"/verified-bots",
		"/threat",
		"/performance",
		"/hardening",
		"/rules",
		"/modsec/rules",
		"/audit",
		"/settings",
	}
	for _, href := range wantHrefs {
		needle := `href="` + href + `"`
		if !strings.Contains(text, needle) {
			t.Errorf("layout.html sidebar missing nav entry for %s", href)
		}
	}

	// Each entry must carry a data-csm-route hook so layout.js can light it.
	for _, route := range []string{
		"dashboard", "incident", "findings", "firewall", "quarantine",
		"cleanup-history", "email", "modsec", "verified-bots", "threat",
		"performance", "hardening", "rules", "modsec-rules", "audit", "settings",
	} {
		needle := `data-csm-route="` + route + `"`
		if !strings.Contains(text, needle) {
			t.Errorf("layout.html sidebar missing data-csm-route hook %s", route)
		}
	}

	// Layout root carries the page name attribute that drives active state.
	if !strings.Contains(text, `data-csm-page="{{template "page" .}}"`) {
		t.Fatal("layout.html body must expose data-csm-page for sidebar active state")
	}

	// Sidebar groups must be present (workflow names visible to operators).
	for _, group := range []string{"overview", "triage", "response", "operations", "configuration"} {
		needle := `data-csm-nav-group="` + group + `"`
		if !strings.Contains(text, needle) {
			t.Errorf("layout.html sidebar missing group hook %s", group)
		}
		needle = `data-csm-nav-toggle="` + group + `"`
		if !strings.Contains(text, needle) {
			t.Errorf("layout.html sidebar missing group toggle %s", group)
		}
	}
	for _, group := range []string{"Overview", "Triage", "Response", "Operations", "Configuration"} {
		needle := `>` + group + `<`
		if !strings.Contains(text, needle) {
			t.Errorf("layout.html sidebar missing group label %s", group)
		}
	}
}

// Pages that change how CSM detects and responds sit together under
// Configuration; Response keeps the pages an operator acts from.
func TestSidebarGroupsPagesByTask(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)
	groups := map[string][]string{}
	for _, part := range strings.Split(text, `data-csm-nav-group="`)[1:] {
		name, _, _ := strings.Cut(part, `"`)
		for _, m := range regexp.MustCompile(`data-csm-route="([a-z-]+)"`).FindAllStringSubmatch(part, -1) {
			groups[name] = append(groups[name], m[1])
		}
	}
	want := map[string][]string{
		"overview":      {"dashboard"},
		"triage":        {"incident", "findings"},
		"response":      {"firewall", "quarantine", "cleanup-history", "email", "modsec", "threat"},
		"operations":    {"performance", "hardening", "audit"},
		"configuration": {"rules", "modsec-rules", "verified-bots", "settings"},
	}
	for name, routes := range want {
		if strings.Join(groups[name], ",") != strings.Join(routes, ",") {
			t.Errorf("sidebar group %s = %v, want %v", name, groups[name], routes)
		}
	}
}

// Only admin credentials open a page (TestHTMLPagesRequireAdminScope), so
// the sidebar has no read-only variant to hide items for.
func TestSidebarStateHooksPresent(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(tmpl), "data-csm-admin-only") {
		t.Error("layout.html marks nav items for a read-only sidebar no page renders")
	}

	js, err := os.ReadFile("../../ui/static/js/layout.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		"csm-nav-groups",
		"localStorage.setItem(NAV_GROUP_STATE_KEY",
		"href + '/'",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("layout.js missing sidebar behavior hook %s", want)
		}
	}
	if strings.Contains(jsText, "authScope") || strings.Contains(jsText, "data-csm-admin-only") {
		t.Error("layout.js still hides nav items for a read-only scope no page renders")
	}

	modsecRules, err := os.ReadFile("../../ui/templates/modsec-rules.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(modsecRules), `{{define "page"}}modsec-rules{{end}}`) {
		t.Fatal("modsec-rules.html must expose page modsec-rules so its sidebar item is active")
	}
}

func TestVerifiedBotsLastRefreshUsesLocalFormatter(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/verified-bots.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	want := `document.getElementById('vbots-ranges-refresh').textContent = br.last_refresh ? CSM.fmtDate(br.last_refresh) : 'never';`
	if !strings.Contains(text, want) {
		t.Fatal("verified-bots.js must render last_refresh through CSM.fmtDate")
	}
	if strings.Contains(text, `textContent = br.last_refresh || 'never'`) {
		t.Fatal("verified-bots.js must not render raw UTC last_refresh")
	}
}

// templateAssetRef is how templates link a static file: {{asset "js/x.js"}}
// renders /static/js/x.js?v=<content hash>.
var templateAssetRef = regexp.MustCompile(`\{\{asset "([^"]+)"\}\}`)

// readTemplateSource reads a template with each {{asset "path"}} written as
// the /static/path it links, so source checks see the linked file.
// runtimeScripts is the shared runtime, in the order layout.html loads it.
var runtimeScripts = []string{"csm-core.js", "csm-format.js", "csm-page.js", "csm-live.js"}

// readRuntimeSource returns the runtime scripts joined in load order, for
// pins that do not depend on which runtime file holds a helper.
func readRuntimeSource() ([]byte, error) {
	var out []byte
	for _, name := range runtimeScripts {
		src, err := os.ReadFile(filepath.Join("../../ui/static/js", name))
		if err != nil {
			return nil, err
		}
		out = append(append(out, src...), '\n')
	}
	return out, nil
}

func readTemplateSource(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return templateAssetRef.ReplaceAllString(string(body), "/static/$1")
}

func TestSharedUIScriptsLoadBeforeTableExtensions(t *testing.T) {
	text := readTemplateSource(t, "../../ui/templates/layout.html")
	want := append(append([]string{"tabler.min.js"}, runtimeScripts...), "toast.js", "csm-ui.js", "table.js")
	last := -1
	for _, name := range want {
		idx := strings.Index(text, `/static/js/`+name)
		if idx < 0 {
			t.Fatalf("layout.html missing shared Web UI script %s", name)
		}
		if idx <= last {
			t.Fatalf("layout.html must load %s in this order", strings.Join(want, ", "))
		}
		last = idx
	}
}

func TestBootstrapAliasRunsBeforeSharedScriptConsumers(t *testing.T) {
	tmpl := readTemplateSource(t, "../../ui/templates/layout.html")
	matches := regexp.MustCompile(`<script src="/static/js/([^"]+\.js)"></script>`).FindAllStringSubmatch(tmpl, -1)
	if len(matches) == 0 {
		t.Fatal("layout.html missing shared script tags")
	}
	order := make(map[string]int, len(matches))
	for i, match := range matches {
		order[match[1]] = i
	}
	csrfOrder, ok := order["csm-core.js"]
	if !ok {
		t.Fatal("layout.html missing csm-core.js")
	}
	tablerOrder, ok := order["tabler.min.js"]
	if !ok {
		t.Fatal("layout.html missing tabler.min.js")
	}
	if tablerOrder >= csrfOrder {
		t.Fatal("csm-core.js must run after tabler.min.js so the Tabler namespace exists")
	}
	for name, idx := range order {
		if name == "tabler.min.js" || name == "csm-core.js" {
			continue
		}
		src, err := os.ReadFile(filepath.Join("../../ui/static/js", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(src)
		if idx < csrfOrder && (strings.Contains(text, "window.bootstrap") || strings.Contains(text, "typeof bootstrap") || strings.Contains(text, "bootstrap.")) {
			t.Fatalf("%s consumes Bootstrap globals before csm-core.js installs the Tabler alias", name)
		}
	}
}

func TestCSRFInstallsTablerBootstrapAlias(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/csm-core.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`if (typeof window !== 'undefined' && !window.bootstrap && window.tabler) {`,
		`window.bootstrap = window.tabler;`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("csm-core.js missing Tabler bootstrap alias fragment %q", fragment)
		}
	}
	if strings.Index(text, `!window.bootstrap`) > strings.Index(text, `window.bootstrap = window.tabler;`) {
		t.Fatal("csm-core.js must guard an existing bootstrap bundle before assigning the Tabler alias")
	}
}

func TestBundledTablerExportsBootstrapComponents(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/tabler.min.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`Tabler v1.5.1`,
		`t.Modal=`,
		`t.Offcanvas=`,
		`t.Tab=`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("tabler.min.js missing Bootstrap component export fragment %q", fragment)
		}
	}
	if strings.Contains(text, `window.bootstrap`) {
		t.Fatal("tabler.min.js unexpectedly exports window.bootstrap; csm-core.js should own the compatibility alias")
	}
}

// TestDashboardLeadsWithPriorityQueue ensures the dashboard surfaces the
// triage-first layout: page header, posture card (with runtime status
// strip), priority queue, and the Components matrix sit above the
// analytics charts. The Recent activity feed was removed; runtime
// watcher state lives in the Components card.
func TestDashboardLeadsWithPriorityQueue(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/dashboard.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)

	for _, want := range []string{
		`class="csm-page-header`,
		`class="csm-status-strip`,
		`id="priority-queue"`,
		`id="components-matrix"`,
		`id="components-feature-flags"`,
		`id="dashboard-summary"`,
		`id="dash-challenge-summary"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("dashboard.html missing required section %q", want)
		}
	}

	// Priority queue must come before the analytics charts.
	priority := strings.Index(text, `id="priority-queue"`)
	timeline := strings.Index(text, `id="timeline-chart"`)
	if priority < 0 || timeline < 0 {
		t.Fatal("dashboard.html missing one of priority queue or timeline chart")
	}
	if priority >= timeline {
		t.Errorf("priority queue must precede the analytics charts (got %d vs %d)", priority, timeline)
	}

	js, err := os.ReadFile("../../ui/static/js/dashboard.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		"loadPriorityQueue",
		"function _startPriorityQueueInterval",
		"renderFeatureFlags",
		"loadComponents",
		"/api/v1/incidents?status=active",
		"href: '/incident#'",
		"_incidentOwner",
		"function loadChallengeSummary",
		"/api/v1/challenge/stats",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("dashboard.js missing %q", want)
		}
	}
	if strings.Contains(jsText, "_trackInterval(setInterval(loadPriorityQueue") {
		t.Fatal("dashboard.js must not register the priority queue interval through the first IIFE's private _trackInterval")
	}
	if !strings.Contains(jsText, `'<span class="btn btn-sm btn-ghost-secondary csm-queue-item__action">'`) {
		t.Fatal("dashboard priority queue action affordance must not be a nested anchor")
	}
}

func TestDashboardSummaryUsesWindowedStatsCounts(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/dashboard.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)

	for _, want := range []string{
		`settled('/api/v1/stats')`,
		`var statsData = results[2].data;`,
		`var day = statsData && statsData.last_24h;`,
		`if (day && Number.isFinite(day.critical) && Number.isFinite(day.high)) {`,
		`_updateSubtitle(activeTotal, day.critical, day.high);`,
		`+ ' (24h)';`,
	} {
		if !strings.Contains(jsText, want) {
			t.Fatalf("dashboard summary is not pinned to /stats 24h counts; missing %q", want)
		}
	}

	for _, stale := range []string{
		"critCountAPI",
		"highCountAPI",
		"findData.critical_count",
		"findData.high_count",
	} {
		if strings.Contains(jsText, stale) {
			t.Fatalf("dashboard summary must not use all-active findings count %q", stale)
		}
	}
}

// TestFindingsAutoRefreshPollsEnrichedEndpoint pins item 4: the auto-refresh
// poller must hit /api/v1/findings/enriched (IP dedup + message rewrite), the
// same shape that renders the table and seeds the comparison keys. Polling the
// raw /api/v1/findings returns a different row count and unrewritten messages,
// so the "New findings detected" banner fired on every poll whenever any
// ip_reputation finding existed, with zero state change.
func TestFindingsAutoRefreshPollsEnrichedEndpoint(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/findings.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)

	if strings.Contains(text, "CSM.poll('/api/v1/findings',") {
		t.Fatal("findings.js auto-refresh polls the raw /api/v1/findings; it must poll the deduped /api/v1/findings/enriched so the count/keys match the rendered table")
	}
	// The comparison identity (ip_reputation rows by message) now lives in
	// the server's list version; TestEnrichedFindingsVersionTracksIPReputation
	// covers it. The page polls that version of the enriched list.
	for _, want := range []string{
		"_findingsPoller = CSM.poll('/api/v1/findings/enriched?fields=version', 15000, function(err, data) {",
		"if (!data || !data.version || !_findingsVersion || data.version === _findingsVersion) return;",
		"initAutoRefresh(data.version);",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("findings.js auto-refresh missing enriched-comparison fragment %q", want)
		}
	}
}

// TestSizeAndSeverityColumnsSortNumerically pins item 5: Size cells carry the
// raw byte count in data-sort (the visible text is pre-formatted, so "9 B"
// sorted after "1.2 MB" lexically) and the findings Severity cell carries a
// numeric rank so the column sorts by severity, not by the label's first
// letter (which only worked by alphabetical coincidence).
func TestSizeAndSeverityColumnsSortNumerically(t *testing.T) {
	findings, err := os.ReadFile("../../ui/static/js/findings.js")
	if err != nil {
		t.Fatal(err)
	}
	findingsText := string(findings)
	for _, want := range []string{
		// The rank comes from the shared severity table; ui/severity_test.js.
		`'<td data-sort="' + CSM.severity(f.severity).rank + '">' + CSM.severityBadge(f.severity) + '</td>'`,
	} {
		if !strings.Contains(findingsText, want) {
			t.Errorf("findings.js missing severity sort-rank fragment %q", want)
		}
	}
	if strings.Contains(findingsText, `'<td><span class="badge badge-' + CSM.esc(CSM.severity(f.severity).cls)`) {
		t.Error("findings.js severity cell still has no data-sort rank")
	}

	quarantine, err := os.ReadFile("../../ui/static/js/quarantine.js")
	if err != nil {
		t.Fatal(err)
	}
	quarantineText := string(quarantine)
	for _, want := range []string{
		`var size = Number(f.size || 0);`,
		`if (!Number.isFinite(size)) size = 0;`,
		`<td data-sort="'+size+'">'+formatSize(f.size)+'</td>`,
	} {
		if !strings.Contains(quarantineText, want) {
			t.Errorf("quarantine.js size cell missing raw-byte data-sort %q", want)
		}
	}

	cleanup, err := os.ReadFile("../../ui/static/js/cleanup-history.js")
	if err != nil {
		t.Fatal(err)
	}
	cleanupText := string(cleanup)
	for _, want := range []string{
		`var bodyBytes = Number(b.body_bytes || 0);`,
		`if (!Number.isFinite(bodyBytes)) bodyBytes = 0;`,
		`'<td data-sort="' + bodyBytes + '">' + formatSize(b.body_bytes) + '</td>'`,
	} {
		if !strings.Contains(cleanupText, want) {
			t.Errorf("cleanup-history.js size cell missing raw-byte data-sort %q", want)
		}
	}

	rules, err := os.ReadFile("../../ui/static/js/rules.js")
	if err != nil {
		t.Fatal(err)
	}
	rulesText := string(rules)
	for _, want := range []string{
		`var size = Number(f.size || 0);`,
		`if (!Number.isFinite(size)) size = 0;`,
		`'<td class="text-muted" data-sort="' + size + '">' + fmtSize(f.size) + '</td>'`,
	} {
		if !strings.Contains(rulesText, want) {
			t.Errorf("rules.js size cell missing raw-byte data-sort %q", want)
		}
	}
}

// TestEmailFindingsUseStructuredAccountIP pins item 6: the email findings
// table renders the account and source IP from the structured fields the
// history endpoint now emits, instead of regex-scraping the human-readable
// message. The old `/from (\d+\.\d+\.\d+\.\d+)/` extractor was IPv4-only and
// left the IP column blank for IPv6 attackers.
func TestEmailFindingsUseStructuredAccountIP(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		"var account = f.account || '';",
		"var ip = f.ip || '';",
		"account: f.account || '',",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("email.js missing structured account/ip fragment %q", want)
		}
	}
	for _, banned := range []string{
		`function extractAccount(`,
		`function extractIP(`,
		`/from (\d+\.\d+\.\d+\.\d+)/`,
	} {
		if strings.Contains(text, banned) {
			t.Errorf("email.js still regex-scrapes account/ip from the message %q", banned)
		}
	}
}

func TestEmailFindingsLoaderClearsAndGuardsState(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)

	for _, want := range []string{
		"var _emailFindingsLoadSeq = 0;",
		"var seq = ++_emailFindingsLoadSeq;",
		"function clearEmailFindingsState()",
		"_emailExportData = [];",
		"if (label) label.textContent = '';",
		"resetEmailFindingsTable();\n            clearEmailFindingsState();\n            return;",
		"if (findings.length === 0) {",
		"emptyRow(tbody, 6, 'mail-search', emptyTitle);",
		"emailTable = new CSM.Table({",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("email.js missing findings state guard fragment %q", want)
		}
	}
	if strings.Contains(text, "CSM.emptyState('No email findings in this period', 6)") {
		t.Error("email.js still renders empty findings outside the shared empty state")
	}
	if strings.Count(text, "if (seq !== _emailFindingsLoadSeq) return;") < 2 {
		t.Error("email.js must ignore stale successful and failed findings responses")
	}
}

// TestHardeningAndRedisGuardZeroAndNoLimit pins item 7: the hardening score
// must not divide by a zero or absent total (a NaN percent fell through every
// threshold and painted the progress bar danger-red), and the performance
// Redis card must render a no-maxmemory ("no limit") Redis with neutral
// styling instead of danger-red -- an unbounded maxmemory is the normal
// default, surfaced as a finding when it matters, not a fault of the card.
func TestHardeningAndRedisGuardZeroAndNoLimit(t *testing.T) {
	hardening, err := os.ReadFile("../../ui/static/js/hardening.js")
	if err != nil {
		t.Fatal(err)
	}
	hardeningText := string(hardening)
	for _, want := range []string{
		"var rawTotal = Number(report.total);",
		"var total = report.total != null && Number.isFinite(rawTotal) && rawTotal > 0 ? Math.floor(rawTotal) : report.results.length;",
		"var rawScore = Number(report.score);",
		"var score = report.score != null && Number.isFinite(rawScore) && rawScore >= 0 ? Math.floor(rawScore) : 0;",
		"if (report.score == null || !Number.isFinite(rawScore) || rawScore < 0) {",
		"if (report.results[si].status === 'pass') score++;",
		"var pct = total > 0 ? Math.round((score / total) * 100) : 0;",
		"document.getElementById('score-text').textContent = score + ' / ' + total + ' checks passed';",
		"if (total === 0) bar.classList.add('bg-secondary');",
	} {
		if !strings.Contains(hardeningText, want) {
			t.Errorf("hardening.js missing zero-total guard fragment %q", want)
		}
	}
	if strings.Contains(hardeningText, "Math.round((report.score / report.total) * 100)") {
		t.Error("hardening.js still divides score by total without a zero guard (NaN percent paints the bar red)")
	}

	perf, err := os.ReadFile("../../ui/static/js/performance.js")
	if err != nil {
		t.Fatal(err)
	}
	perfText := string(perf)
	if !strings.Contains(perfText, "redisEl.className = 'h1 mb-0';") {
		t.Error("performance.js must render a no-limit Redis card with neutral styling")
	}
	if strings.Contains(perfText, "(redisMem > 0 ? 'text-danger' : '')") {
		t.Error("performance.js still paints a healthy no-maxmemory Redis card red")
	}
}

// TestDarkPaletteConsolidatedToSingleTokenSet pins item 8: the dark theme had
// two disagreeing palettes -- a --csm-* token set and a parallel hardcoded
// literal set (#1a2234 page, #2d3a4e border, #c8d3e0 text) repeated across ~40
// rules -- plus undefined --csm-success/--csm-secondary tokens that left the SSE
// status dots on the light-theme fallback colors even in dark mode. The dark
// surface palette is now defined once as tokens and the remaining overrides use
// those tokens without reintroducing a competing important rule.
func TestDarkPaletteConsolidatedToSingleTokenSet(t *testing.T) {
	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	text := string(css)
	rules := parseCSSRules(text)
	rootVars := cssVariables(rules[":root"])
	darkVars := cssVariables(rules[".theme-dark"])

	for _, want := range []string{
		// success/secondary defined in both themes (were undefined).
		"--csm-success: #2fb344;",
		"--csm-secondary: #6c757d;",
		"--csm-success: #51cf66;",
		"--csm-secondary: #94a3b8;",
		// single dark surface palette, defined once.
		"--csm-bg-page: #f5f7fb;",
		"--csm-bg-page: #1a2234;",
		"--csm-border: #2d3a4e;",
		"--csm-text: #c8d3e0;",
		"--csm-text-muted: #8d99ad;",
		// overrides now reference the tokens.
		".theme-dark .card { background-color: var(--csm-bg-card); border-color: var(--csm-border); color: var(--csm-text); }",
		".theme-dark .text-muted { color: var(--csm-text-muted) !important; }",
		".theme-dark .navbar { background-color: var(--csm-bg-page); border-color: var(--csm-border); }",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("csm.css missing consolidated dark-palette fragment %q", want)
		}
	}

	// Each dark surface literal must survive only as its single token
	// definition (plus, for the text color, the one defensive var() fallback
	// on the command palette), never as a scattered hardcoded value.
	for lit, want := range map[string]int{
		"#1a2234": 1, // --csm-bg-page definition
		"#2d3a4e": 1, // --csm-border definition
		"#8d99ad": 1, // --csm-text-muted definition
		"#c8d3e0": 2, // --csm-text definition + .csm-palette__box var() fallback
	} {
		if got := strings.Count(text, lit); got != want {
			t.Errorf("csm.css literal %s appears %d times, want %d (consolidate to var(--csm-*))", lit, got, want)
		}
	}
	// The old divergent dark border token value is gone.
	if strings.Contains(text, "#334155") {
		t.Error("csm.css still defines the divergent #334155 dark border; unify on --csm-border")
	}

	for _, tc := range []struct {
		selector string
		property string
		want     string
	}{
		{".csm-sse-pill", "color", "var(--csm-secondary)"},
		{".csm-sse-pill__dot", "background", "var(--csm-secondary)"},
		{".csm-sse-pill.is-connecting .csm-sse-pill__dot", "background", "var(--csm-warning)"},
		{".csm-sse-pill.is-reconnecting .csm-sse-pill__dot", "background", "var(--csm-warning)"},
		{".csm-sse-pill.is-connected .csm-sse-pill__dot", "background", "var(--csm-success)"},
		{".csm-sse-pill.is-disconnected .csm-sse-pill__dot", "background", "var(--csm-secondary)"},
	} {
		if got := cssDeclaration(t, rules, tc.selector, tc.property); got != tc.want {
			t.Errorf("csm.css %s %s = %q, want %q", tc.selector, tc.property, got, tc.want)
		}
	}

	navbarBG := cssDeclaration(t, rules, ".theme-dark .navbar", "background-color")
	if strings.Contains(navbarBG, "!important") {
		t.Fatal("dark navbar background must not be important; it prevents later tokenized component overrides from winning")
	}
	if got := resolveCSSColor(t, navbarBG, darkVars); got != "#1a2234" {
		t.Fatalf("dark navbar background resolves to %s, want page token #1a2234", got)
	}
	if got := resolveCSSColor(t, cssDeclaration(t, rules, ".theme-dark .csm-topbar", "background"), darkVars); got != "#1e293b" {
		t.Fatalf("dark topbar background resolves to %s, want card token #1e293b", got)
	}
	if navbarIdx, topbarIdx := strings.Index(text, ".theme-dark .navbar"), strings.Index(text, ".theme-dark .csm-topbar"); navbarIdx < 0 || topbarIdx < 0 || navbarIdx > topbarIdx {
		t.Fatal("dark topbar rule must remain after dark navbar rule so equal-specificity background declarations cascade correctly")
	}

	csmVarUse := regexp.MustCompile(`var\(\s*(--csm-[a-z0-9-]+)(?:\s*,[^)]*)?\)`)
	seen := make(map[string]struct{})
	for _, match := range csmVarUse.FindAllStringSubmatch(text, -1) {
		name := match[1]
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		if _, ok := rootVars[name]; !ok {
			t.Errorf("csm.css uses %s without defining it in :root", name)
		}
		if _, ok := darkVars[name]; !ok {
			t.Errorf("csm.css uses %s without defining it in .theme-dark", name)
		}
	}
}

// TestSeverityBadgesUseCanonicalTokenClasses pins item 9: severity values must
// render through the token-backed .badge-critical/.badge-high/.badge-warning
// classes everywhere. Label-only tables use CSM.severityClassFromLabel. The
// incident list mapped CRITICAL to the gray Bootstrap "dark" badge while HIGH
// was red, so the most severe incident looked the least severe; the modsec
// events table used a separate solid bg-red/bg-orange/bg-yellow scale.
func TestSeverityBadgesUseCanonicalTokenClasses(t *testing.T) {
	ui, err := os.ReadFile("../../ui/static/js/csm-ui.js")
	if err != nil {
		t.Fatal(err)
	}
	uiText := string(ui)
	for _, want := range []string{
		// One table for levels and labels; ui/severity_test.js drives it.
		"CSM.severity = function(value) {",
		"{ level: 2, label: 'CRITICAL', cls: 'critical',",
		"{ level: 1, label: 'HIGH', cls: 'high',",
		"{ level: 0, label: 'WARNING', cls: 'warning',",
		"label: 'UNKNOWN', cls: 'secondary'",
		"var label = value.trim().toUpperCase();",
	} {
		if !strings.Contains(uiText, want) {
			t.Errorf("csm-ui.js missing canonical severity helper fragment %q", want)
		}
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	for _, want := range []string{
		".badge-secondary { background: var(--csm-secondary); color: #fff; }",
		".theme-dark .badge-secondary { color: #1a1a1a; }",
	} {
		if !strings.Contains(cssText, want) {
			t.Errorf("csm.css missing neutral severity fallback badge fragment %q", want)
		}
	}

	incident, err := os.ReadFile("../../ui/static/js/incident.js")
	if err != nil {
		t.Fatal(err)
	}
	incidentText := string(incident)
	if strings.Contains(incidentText, "CRITICAL: 'dark'") {
		t.Error("incident.js still maps CRITICAL to the gray Bootstrap dark badge; use the canonical severity tokens")
	}
	if strings.Contains(incidentText, "sevClasses[inc.severity]") {
		t.Error("incident.js still renders the incident-list severity from its own sevClasses map")
	}
	if !strings.Contains(incidentText, `'<td data-sort="' + CSM.severity(inc.severity).rank + '">' + CSM.severityBadge(inc.severity) + '</td>'`) {
		t.Error("incident.js list severity cell must render the canonical token badge via CSM.severity")
	}

	modsec, err := os.ReadFile("../../ui/static/js/modsec.js")
	if err != nil {
		t.Fatal(err)
	}
	modsecText := string(modsec)
	if strings.Contains(modsecText, "'bg-red' : e.severity === 'HIGH' ? 'bg-orange'") {
		t.Error("modsec.js events table still uses the solid bg-red/bg-orange/bg-yellow severity scale")
	}
	for _, want := range []string{
		`'<td>' + CSM.severityBadge(e.severity) + '</td>'`,
	} {
		if !strings.Contains(modsecText, want) {
			t.Errorf("modsec.js events severity badge missing canonical token fragment %q", want)
		}
	}
}

func TestIncidentPageUsesDetailPanelDeepLinks(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/incident.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)
	if strings.Contains(text, `id="incident-detail"`) {
		t.Fatal("incident.html should use the shared detail panel instead of an inline detail card")
	}

	js, err := os.ReadFile("../../ui/static/js/incident.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		"incidentIDFromHash",
		"CSM.detailPanel.open",
		"hashchange",
		"pendingIncidentID",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("incident.js missing detail-panel deep-link hook %q", want)
		}
	}
}

// TestIncidentPageHasGroupedTab pins that the /incident page exposes the
// grouped view (Phase 8.10). The handler / builder are tested separately;
// this test only verifies the template hook the JS attaches to.
func TestIncidentPageHasGroupedTab(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/incident.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)
	for _, want := range []string{
		`id="grouped-tab"`,
		`id="grouped-panel"`,
		`id="grouped-content"`,
		`id="grouped-status-filter"`,
		`id="grouped-kind-filter"`,
		`value="mailbox_bruteforce"`,
		`value="web_attack"`,
		`value="host_takeover"`,
		`csm-summary-list`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("incident.html missing grouped-view hook %q", want)
		}
	}
	js, err := os.ReadFile("../../ui/static/js/incident.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		`/api/v1/incidents/groups`,
		`function loadGroups`,
		`function renderGroups`,
		`function openGroupDetail`,
		`switchTab('grouped')`,
		`var kindLabel = CSM.incidentKindLabel;`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("incident.js missing grouped-view hook %q", want)
		}
	}
	ui, err := os.ReadFile("../../ui/static/js/csm-ui.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`case 'mailbox_bruteforce':`,
		`Mailbox brute force`,
		`case 'web_attack':`,
		`Web attack`,
		`case 'host_takeover':`,
		`Host takeover`,
	} {
		if !strings.Contains(string(ui), want) {
			t.Errorf("csm-ui.js missing incident kind label %q", want)
		}
	}
}

func TestIncidentFirewallStatusGuardsAsyncPanelUpdates(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/incident.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		"data-csm-fw-ip",
		"data-csm-fw-base-class",
		"function setFirewallStatus",
		"setFirewallStatus(target, requestedIP",
		"groupedPageTotal = 0",
		"groupedPageReturned = 0",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("incident.js missing firewall-status regression hook %q", want)
		}
	}
	if strings.Contains(jsText, "className = 'col-8 text-") {
		t.Fatal("incident.js must not replace firewall status layout classes with grouped-detail classes")
	}
}

// TestInventoryPagesAdoptCsmToolbar asserts the secondary cleanup pass
// migrated card-action filter rows on inventory pages onto the canonical
// csm-toolbar primitive so toolbars look consistent across the UI.
func TestInventoryPagesAdoptCsmToolbar(t *testing.T) {
	pages := []string{
		"audit.html",
		"quarantine.html",
		"cleanup-history.html",
		"threat.html",
	}
	for _, name := range pages {
		path := "../../ui/templates/" + name
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !strings.Contains(string(src), "csm-toolbar") {
			t.Errorf("%s does not adopt csm-toolbar", name)
		}
	}
}

// The bulk buttons moved from Cleanup History to Quarantine: both lock
// together while one runs, and the running one shows progress and gets its
// own markup, icon included, back afterwards.
func TestQuarantineBulkButtonsLockTogether(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/quarantine.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		`['bulk-restore-btn', 'bulk-delete-btn'].forEach(function(id) {`,
		`if (btn) btn.disabled = true;`,
		`var idleHTML = busyBtn ? busyBtn.innerHTML : '';`,
		`if (busyBtn) busyBtn.innerHTML = busy.html;`,
		`if (busyBtn) busyBtn.innerHTML = idleHTML;`,
		`{ id: 'bulk-restore-btn', html: '<i class="ti ti-restore me-1"></i>Restoring...' }`,
		`{ id: 'bulk-delete-btn', html: '<i class="ti ti-trash me-1"></i>Deleting...' }`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("quarantine.js missing bulk-button lock fragment %q", want)
		}
	}
	if strings.Contains(text, `var origText = btn.textContent`) || strings.Contains(text, `btn.textContent = label`) {
		t.Error("quarantine.js must preserve button HTML; textContent drops the action icons")
	}
}

// TestModSecPageUsesPhase8Primitives asserts the modsec workbench leads
// with the WAF pressure summary list and the side summaries, and that
// modsec.js wires up the new shared helpers.
func TestModSecPageUsesPhase8Primitives(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/modsec.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)
	for _, want := range []string{
		`class="csm-page-header`,
		`id="modsec-status-strip"`,
		`id="modsec-pressure"`,
		`csm-summary-list`,
		`id="modsec-top-rules"`,
		`id="modsec-top-domains"`,
		`id="modsec-tab-blocked"`,
		`id="modsec-tab-events"`,
		`<a href="/modsec/rules" class="btn btn-ghost-secondary btn-sm"><i class="ti ti-settings"></i>&nbsp;Manage Rules</a>`,
		`class="csm-toolbar"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("modsec.html missing phase-8 hook %q", want)
		}
	}
	// The rule manager is reached from the header link; a tab holding only
	// that link again was removed.
	for _, banned := range []string{
		`id="modsec-tab-rules"`,
		`id="stat-total"`,
		`id="stat-ips"`,
		`id="stat-escalated"`,
		`id="stat-top-rule"`,
	} {
		if strings.Contains(text, banned) {
			t.Errorf("modsec.html still contains legacy stat element %q", banned)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/modsec.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		`/api/v1/modsec/blocks`,
		`/api/v1/modsec/events`,
		`renderActiveWAFPressure`,
		`renderSideSummaries`,
		`CSM.summaryItem`,
		`CSM.detailPanel.open`,
		`CSM.applyTruncateMiddle`,
		`stickyHeader`,
		`onRowClick`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("modsec.js missing phase-8 hook %q", want)
		}
	}
	for _, want := range []string{
		`data-label="Last Seen" data-sort="' + CSM.attr(sortInstant(b.last_seen)) + '"`,
		`class="text-nowrap" data-sort="' + CSM.attr(sortInstant(e.time)) + '"`,
		`CSM.fmtDate(e.time)`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("modsec.js missing local timestamp sort fragment %q", want)
		}
	}
	for _, bad := range []string{
		`data-timestamp="' + CSM.attr(b.last_seen`,
		`data-timestamp="' + CSM.attr(e.time`,
	} {
		if strings.Contains(jsText, bad) {
			t.Errorf("modsec.js must not mark absolute timestamp cells with initTimeAgo hook %q", bad)
		}
	}
}

// TestEmailPageUsesPhase8Primitives asserts the email page dropped the old
// six-card stat row in favour of recent rejects, grouped action rows and
// the job tabs (Overview / Queue / Held mail / Rejects / Sending accounts /
// Provider delays / Findings), and that email.js no longer touches the
// removed stat-card IDs.
func TestEmailPageUsesPhase8Primitives(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/email.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)

	for _, want := range []string{
		`class="csm-page-header`,
		`id="email-rejects-tbody"`,
		`id="email-action-groups"`,
		`csm-summary-list`,
		`id="email-protection"`,
		`id="email-tab-findings"`,
		`id="email-filter-auth"`,
		`id="email-tab-overview"`,
		`id="email-tab-queue"`,
		`id="email-tab-held"`,
		`id="email-tab-rejects"`,
		`id="email-sending-table"`,
		`id="email-tab-forwarders"`,
		`id="email-tab-delays"`,
		`id="email-tab-sending"`,
		`id="email-held-tbody"`,
		`id="email-tab-suspended"`,
		`id="email-suspended-tbody"`,
		`class="csm-toolbar"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("email.html missing phase-8 hook %q", want)
		}
	}

	// The legacy six-card stat row, single filter form, and recent-threats
	// card must be gone -- the plan rules them out as the first viewport.
	for _, banned := range []string{
		`id="stat-queue"`,
		`id="stat-phishing"`,
		`id="stat-accounts"`,
		`id="stat-malware-blocked"`,
		`id="stat-compromised"`,
		`id="stat-queue-alerts"`,
		`id="email-filters"`,
		`id="recent-threats"`,
		`id="email-status-strip"`,
		`id="email-protection-state"`,
		`id="email-tab-auth"`,
		`id="filter-from"`,
		`id="filter-to"`,
		`value="mail_queue_unavailable"`,
	} {
		if strings.Contains(text, banned) {
			t.Errorf("email.html still contains legacy element %q", banned)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		`/api/v1/email/groups`,
		`renderActionGroups`,
		`/api/v1/email/rejects`,
		`renderProtection`,
		`CSM.summaryItem`,
		`CSM.detailPanel.open`,
		`/api/v1/email/forwarders`,
		`renderForwarders`,
		`/api/v1/email/deferrals`,
		`renderDeliverability`,
		`/api/v1/email/queue-composition`,
		`renderQueueComposition`,
		`/api/v1/email/queue/flush-backscatter`,
		`flushBackscatter`,
		`backscatter message(s) no longer queued`,
		`/api/v1/email/held`,
		`renderHeld`,
		`/api/v1/email/checks`,
		`/api/v1/email/suspensions`,
		`renderSuspended`,
		`releaseSuspended`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("email.js missing phase-8 hook %q", want)
		}
	}
	for _, banned := range []string{
		`updateStatCards`,
		`renderRecentThreats`,
		`refreshStatusStrip`,
		`/api/v1/blocked-ips`,
		`EMAIL_CHECKS`,
		`loadAuthGroups`,
	} {
		if strings.Contains(jsText, banned) {
			t.Errorf("email.js still references removed helper %q", banned)
		}
	}
}

func TestEmailQueueUnavailableDoesNotRenderAsZero(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(js)
	for _, want := range []string{
		`if (q.unavailable)`,
		`'queue size unknown'`,
		`CSM.loadError(el, loadOverview, { title: 'Queue size unknown', error: _overviewErr || 'CSM could not read the mail queue.' });`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("email.js does not render an unreadable queue distinctly; missing %q", want)
		}
	}
	// The page's check list comes from emailChecks, so the operator can
	// still filter on the check that reports the unreadable queue.
	if _, ok := emailCheckKinds["mail_queue_unavailable"]; !ok {
		t.Error("the email check list the page loads lacks mail_queue_unavailable")
	}
}

func TestEmailForwardersRenderEscapesInventoryValues(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	for _, fragment := range []string{
		`var FWD_PROVIDER_BADGE = Object.create(null);`,
		`Object.prototype.hasOwnProperty.call(FWD_PROVIDER_BADGE, provider)`,
		`'<span class="badge ' + CSM.attr(cls) + ' me-1">' + CSM.esc(providerName(provider)) + '</span>'`,
		`CSM.esc(f.destinations[d].address)`,
		`CSM.esc(f.source)`,
		`CSM.esc(f.owner)`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("email.js forwarder renderer missing escape fragment %q", fragment)
		}
	}
}

// TestEmailSuspendedRenderBuildsNoMarkup ensures mailbox names, reasons and
// actors from mail logs are set as text, never parsed as HTML, and that the
// finding link and Release action carry values through safe channels.
func TestEmailSuspendedRenderBuildsNoMarkup(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	start := strings.Index(text, "// ---------- Suspended mailboxes tab")
	end := strings.Index(text, "// ---------- Forwarders tab")
	if start < 0 || end < start {
		t.Fatal("email.js missing suspended mailboxes block before the forwarders tab")
	}
	block := text[start:end]
	for _, banned := range []string{`innerHTML`, `outerHTML`, `insertAdjacentHTML`} {
		if strings.Contains(block, banned) {
			t.Fatalf("suspended mailboxes renderer builds markup from strings: %q", banned)
		}
	}
	for _, fragment := range []string{
		`rejectCell('Mailbox or account', r.subject)`,
		`link.href = '/findings?check=' + encodeURIComponent(r.check || '');`,
		`node('div', 'text-muted small', r.reason || '')`,
		`'/api/v1/email/suspensions/' + encodeURIComponent(r.id) + '/release'`,
	} {
		if !strings.Contains(block, fragment) {
			t.Fatalf("email.js suspended mailboxes renderer missing fragment %q", fragment)
		}
	}
}

// TestEmailDeliverabilityRenderEscapesProviderValues ensures the deferral
// panels never parse provider/IP/reason text from a remote MTA's error as
// HTML: the Provider delays block builds no markup from strings and sets
// that text as text.
func TestEmailDeliverabilityRenderEscapesProviderValues(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	start := strings.Index(text, "// ---------- Provider delays tab")
	end := strings.Index(text, "// ---------- Outbound abuse events")
	if start < 0 || end < start {
		t.Fatal("email.js missing provider delays block")
	}
	block := text[start:end]
	for _, banned := range []string{`innerHTML`, `outerHTML`, `insertAdjacentHTML`} {
		if strings.Contains(block, banned) {
			t.Fatalf("provider delays renderer builds markup from strings: %q", banned)
		}
	}
	for _, fragment := range []string{
		`rejectCell('Provider', providerName(p.provider))`,
		`addr.appendChild(node('span', 'font-monospace', String(ip.ip || '')));`,
		`node('span', 'badge me-1 ' + color, words`,
		`node('div', 'font-monospace small csm-break-word', String(p.sample))`,
		`td.textContent = formatDeferralCount(value);`,
	} {
		if !strings.Contains(block, fragment) {
			t.Fatalf("email.js provider delays renderer missing text fragment %q", fragment)
		}
	}
}

func TestEmailDeliverabilityCountsPreserveLargeValues(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	start := strings.Index(text, "// ---------- Provider delays tab")
	end := strings.Index(text, "// ---------- Tab activation")
	if start < 0 || end < start {
		t.Fatal("email.js missing deliverability block")
	}
	block := text[start:end]
	for _, banned := range []string{`| 0`, `|0`} {
		if strings.Contains(block, banned) {
			t.Fatalf("deliverability counts must not use 32-bit bitwise coercion %q", banned)
		}
	}
	for _, fragment := range []string{
		`function formatDeferralCount(value)`,
		`if (/^\d+$/.test(trimmed)) return formatIntegerString(trimmed);`,
		`return CSM.formatNumber(Math.floor(value));`,
		`return '0';`,
	} {
		if !strings.Contains(block, fragment) {
			t.Fatalf("email.js deliverability count formatter missing fragment %q", fragment)
		}
	}
}

func TestEmailQueueCompositionRenderEscapesValues(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	start := strings.Index(text, "// ---------- Queue composition")
	end := strings.Index(text, "// ---------- Tab activation")
	if start < 0 || end < start {
		t.Fatal("email.js missing queue composition block")
	}
	block := text[start:end]
	for _, banned := range []string{`| 0`, `|0`} {
		if strings.Contains(block, banned) {
			t.Fatalf("queue composition counts must not use 32-bit bitwise coercion %q", banned)
		}
	}
	for _, fragment := range []string{
		`function queueCount(value)`,
		`return Math.floor(n);`,
		`CSM.esc(rc.address)`,
		`CSM.formatNumber(queueCount(rc.count))`,
		`CSM.esc(label)`,
		`CSM.attr(cls || '')`,
		`CSM.esc(String(value))`,
	} {
		if !strings.Contains(block, fragment) {
			t.Fatalf("email.js queue composition renderer missing fragment %q", fragment)
		}
	}
}

// TestFindingsPageUsesPhase4Primitives ensures findings.html adopted the
// shared layout primitives in phase 4 and that findings.js routes detail
// rendering through CSM.detailPanel rather than inserting an inline
// `tr.finding-detail-row`.
func TestFindingsPageUsesPhase4Primitives(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/findings.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)

	for _, want := range []string{
		`class="csm-page-header`,
		`id="open-scan-modal"`,
		`id="scan-account-modal"`,
		`id="group-mode-toggle"`,
		`data-group-mode="account"`,
		`class="csm-toolbar"`,
		`id="findings-bulk-bar"`,
		`class="csm-sticky-actions"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("findings.html missing phase-4 hook %q", want)
		}
	}

	// The legacy scan card and inline bulk-action wrapper must be gone.
	for _, banned := range []string{
		`id="scan-card"`,
		`id="scan-header"`,
		`id="scan-body"`,
		`id="bulk-actions"`,
	} {
		if strings.Contains(text, banned) {
			t.Errorf("findings.html still contains legacy element %q", banned)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/findings.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		"CSM.detailPanel.open",
		"findings-bulk-bar",
		"clearAllSelections",
		"syncGroupModeButtons",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("findings.js missing phase-4 hook %q", want)
		}
	}
	if strings.Contains(jsText, "finding-detail-row") {
		t.Error("findings.js still inserts the legacy finding-detail-row tr; use CSM.detailPanel")
	}
	if strings.Contains(jsText, "document.createElement('style')") {
		t.Error("findings.js must keep group-row CSS in csm.css, not inject a style tag")
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".csm-group-header") {
		t.Fatal("csm.css missing grouped findings row styles")
	}

	historyJS, err := os.ReadFile("../../ui/static/js/history.js")
	if err != nil {
		t.Fatal(err)
	}
	historyText := string(historyJS)
	for _, want := range []string{
		`params.get('tab') === 'history'`,
		`params.get('severity')`,
		`window.bootstrap && window.bootstrap.Tab`,
		`window.bootstrap.Tab.getOrCreateInstance(historyTabLink)`,
		`activateHistoryTabFallback`,
		`historyPane.classList.add('active', 'show')`,
		`initHistory();`,
	} {
		if !strings.Contains(historyText, want) {
			t.Errorf("history.js missing history URL restore hook %q", want)
		}
	}
	if strings.Contains(historyText, `typeof bootstrap`) || strings.Contains(historyText, `new bootstrap.Tab`) {
		t.Error("history.js should use window.bootstrap and keep the no-Bootstrap fallback path")
	}
}

// TestFirewallPageSplitIntoSubviews ensures the firewall page exposes the
// six routine subviews plus the danger zone, and that each subview is
// addressable through ?view=<name>. Destructive actions must live under
// the danger section so the default Overview cannot trigger them.
func TestFirewallPageSplitIntoSubviews(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/firewall.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)

	for _, want := range []string{
		`class="csm-page-header`,
		`id="fw-subview-nav"`,
		`id="lookup-form"`,
		`id="lookup-result"`,
		`class="csm-danger-zone`,
		`href="/settings?section=firewall"`,
		`id="fw-chal-pending"`,
		`id="fw-chal-escalated"`,
		`id="fw-chal-bychecks"`,
		`id="fw-chal-recent"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("firewall.html missing phase-5 hook %q", want)
		}
	}

	for _, view := range []string{"overview", "blocks", "allow", "config", "audit", "danger"} {
		section := `data-fw-view="` + view + `"`
		if !strings.Contains(text, section) {
			t.Errorf("firewall.html missing subview section %s", section)
		}
		nav := `data-fw-nav="` + view + `"`
		if !strings.Contains(text, nav) {
			t.Errorf("firewall.html missing subview nav %s", nav)
		}
	}

	// The destructive Flush button must live inside the danger section.
	dangerStart := strings.Index(text, `data-fw-view="danger"`)
	flushIdx := strings.Index(text, `id="flush-blocked-btn"`)
	if dangerStart < 0 || flushIdx < 0 || flushIdx < dangerStart {
		t.Fatal("flush-blocked-btn must live under the danger subview, not the overview")
	}
	// The Unblock-selected-IPs orphan button was removed: per-row Unblock
	// covers single-IP cases and Flush blocked IPs covers the bulk case.
	if strings.Contains(text, `id="bulk-unblock-btn"`) {
		t.Fatal("bulk-unblock-btn must not be reintroduced; per-row Unblock and Flush blocked IPs cover the workflow")
	}

	js, err := os.ReadFile("../../ui/static/js/firewall.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		`URLSearchParams(window.location.search)`,
		`history.replaceState`,
		`data-fw-view`,
		`switchFirewallView('overview')`,
		`confirmDangerAction(msg, 'FLUSH')`,
		`function loadChallenges()`,
		`/api/v1/challenge/stats`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("firewall.js missing subview switcher hook %q", want)
		}
	}
}

// TestSettingsSchemaCarriesFieldGroups asserts the firewall and threshold
// sections expose inner field-group labels so settings.js can render
// fieldsets per topic instead of one flat grid. The test is presence-only;
// per-field assignment lives in the schema and is reviewed there.
func TestSettingsSchemaCarriesFieldGroups(t *testing.T) {
	src, err := os.ReadFile("../../internal/webui/settings_schema.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		`FieldGroup string`,
		`YAMLPath: "domlog_max_files"`,
		`YAMLPath: "domlog_tail_lines"`,
		`YAMLPath: "domlog_max_age_min"`,
		`YAMLPath: "mail_log_tail_lines"`,
		`YAMLPath: "syslog_messages_tail_lines"`,
		"FieldGroupAccessPorts",
		"FieldGroupRateLimits",
		"FieldGroupFloodProtection",
		"FieldGroupGeoDynDNS",
		"FieldGroupSMTPControls",
		"FieldGroupLogging",
		"FieldGroupLimits",
		"FieldGroupScanIntervals",
		"FieldGroupWebBruteForce",
		"FieldGroupMailBruteForce",
		"FieldGroupSMTPBruteForce",
		"FieldGroupAccountSpray",
		"FieldGroupStateRetention",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("settings_schema.go missing field-group constant %q", want)
		}
	}

	// Spot-check that firewall and thresholds carry FieldGroup annotations
	// (any occurrence beyond the type definition demonstrates application).
	if strings.Count(text, "FieldGroup: FieldGroup") < 20 {
		t.Errorf("settings_schema.go has too few FieldGroup annotations; firewall + thresholds were not annotated")
	}
}

// TestSettingsPageRendersFieldsetsAndSearch asserts the Phase 6 hooks land
// in settings.html and settings.js: a free-text section search plus the
// field-group rendering branch.
func TestSettingsPageRendersFieldsetsAndSearch(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/settings.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tmpl), `id="settings-search"`) {
		t.Fatal("settings.html missing settings-search input")
	}

	js, err := os.ReadFile("../../ui/static/js/settings.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		"filterNav",
		"sectionSearchText",
		"item.dataset.search",
		"field.label",
		"field.yaml_path",
		"hasGroups",
		"settings-field-group",
		"f.field_group",
		"showValidationErrors",
		"pendingSectionsSentence",
		"hideSettingsBanner",
		"currentStartToken",
		"function startMarker(data)",
		"data.started_at_token || data.started_at || \"\"",
		"acceptFirstStartToken",
		"pollRestart(responseStartToken || previousStartToken, acceptFirstStartToken)",
		"const marker = startMarker(data)",
		"timeoutMs: 3000",
		"Restart not confirmed.",
		"settings-rollback-footer",
		"settings-secret-set",
		`data.error || (action + " failed: " + resp.status)`,
		`await failText(resp, "Save")`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("settings.js missing phase-6 hook %q", want)
		}
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	for _, want := range []string{
		".settings-field-group",
		".settings-field-group__legend",
		".settings-search",
		".settings-secret-set",
	} {
		if !strings.Contains(cssText, want) {
			t.Errorf("csm.css missing phase-6 class %q", want)
		}
	}
	if !regexp.MustCompile(`(?s)\.settings-panel-footer\s*\{[^}]*position:\s*sticky`).MatchString(cssText) {
		t.Error("settings panel footer must be sticky so save controls stay visible while scrolling")
	}
}

// TestEveryOperatorPageUsesSharedHeader ensures every operator-facing page
// adopts the .csm-page-header primitive instead of the legacy Tabler
// page-header so the Web UI shares one skeleton. Login is excluded
// because it has no operator chrome.
func TestEveryOperatorPageUsesSharedHeader(t *testing.T) {
	pages := []string{
		"account.html", "audit.html", "cleanup-history.html",
		"dashboard.html", "email.html", "findings.html", "firewall.html",
		"hardening.html", "incident.html", "modsec.html",
		"modsec-rules.html", "performance.html", "quarantine.html",
		"rules.html", "settings.html", "threat.html", "verified-bots.html",
	}
	for _, name := range pages {
		path := "../../ui/templates/" + name
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := string(src)
		if !sourceHasClass(text, "csm-page-header") {
			t.Errorf("%s missing .csm-page-header primitive", name)
		}
		if sourceHasClass(text, "page-header") {
			t.Errorf("%s still uses legacy Tabler page-header; switch to csm-page-header", name)
		}
		if !strings.Contains(text, `<h1 class="csm-page-header__title"`) {
			t.Errorf("%s must expose the page title as the page-level h1", name)
		}
		if strings.Contains(text, `<h2 class="csm-page-header__title"`) {
			t.Errorf("%s still renders the shared page title as h2", name)
		}
	}

	layout, err := os.ReadFile("../../ui/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(layout), `<h1 class="navbar-brand`) {
		t.Fatal("layout.html must not use the product brand as the page-level h1")
	}
}

func TestModSecRulesPageHasNoPlaceholderCards(t *testing.T) {
	src, err := os.ReadFile("../../ui/templates/modsec-rules.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, banned := range []string{"owasp crs rule management coming soon", "owasp crs placeholder"} {
		if strings.Contains(strings.ToLower(text), banned) {
			t.Fatalf("modsec-rules.html still contains placeholder copy %q", banned)
		}
	}
	if !sourceHasClass(text, "csm-empty") {
		t.Fatal("modsec-rules.html should use the shared csm-empty state for loading/unconfigured states")
	}
}

func TestSettingsIntArraySubmitsRawTokens(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/settings.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if strings.Contains(text, "parseInt(tokens[i], 10)") {
		t.Fatal("settings.js must not coerce malformed port tokens before backend validation")
	}
	if !strings.Contains(text, `Number.isSafeInteger(n)`) {
		t.Fatal("settings.js should only coerce safe integer port tokens")
	}
	if !strings.Contains(text, `out.push(token)`) {
		t.Fatal("settings.js should keep malformed []int tokens for backend validation")
	}
}

// TestThreatAccountListEscapesAccountNames pins WEB_ROADMAP P1.1: the
// "Accounts Targeted" cell in the IP lookup card joined account names raw
// into the table HTML. Account identifiers can contain "<" / ">" / "&" once
// custom-username modules are enabled, opening a stored XSS on whoever
// opens that detail card.
func TestThreatAccountListEscapesAccountNames(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/threat.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if strings.Contains(text, "Object.keys(rec.accounts).join(") {
		t.Fatal("threat.js still joins account names without CSM.esc; XSS regression")
	}
	// accountHTML links a valid account name and escapes both the link text
	// and any other value; ui/accountlinks_test.js renders a hostile name.
	if !strings.Contains(text, "Object.keys(rec.accounts).map(accountHTML).join(") ||
		!strings.Contains(text, "return url?'<a href=\"'+CSM.attr(url)+'\">'+CSM.esc(name)+'</a>':CSM.esc(name);") {
		t.Fatal("threat.js must escape every account name before joining for the IP lookup card")
	}
}

// TestCountryFlagRejectsMalformedInput pins WEB_ROADMAP P1.1: the unbounded
// String.fromCodePoint.apply path could throw RangeError on non-2-char
// input or smuggle non-regional-indicator code points into the document.
// The hardened version validates the original input as ASCII letters
// before Unicode case folding or fromCodePoint.
func TestCountryFlagRejectsMalformedInput(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/csm-ui.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	start := strings.Index(text, "CSM.countryFlag = function(code) {")
	if start == -1 {
		t.Fatal("csm-ui.js missing countryFlag helper")
	}
	end := strings.Index(text[start:], "\n};")
	if end == -1 {
		t.Fatal("csm-ui.js countryFlag helper has no function terminator")
	}
	countryFlagBody := text[start : start+end]
	if strings.Contains(text, "String.fromCodePoint.apply(null,") {
		t.Fatal("csm-ui.js still uses fromCodePoint.apply; switch to validated direct call")
	}
	for _, fragment := range []string{
		`if (typeof code !== 'string' || code.length !== 2) return '';`,
		`var a = code.charCodeAt(0), b = code.charCodeAt(1);`,
		`if (a >= 97 && a <= 122) a -= 32;`,
		`else if (a < 65 || a > 90) return '';`,
		`if (b >= 97 && b <= 122) b -= 32;`,
		`else if (b < 65 || b > 90) return '';`,
		`return String.fromCodePoint(127397 + a, 127397 + b);`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("csm-ui.js missing countryFlag guard fragment %q", fragment)
		}
	}
	if strings.Contains(countryFlagBody, "toUpperCase") {
		t.Fatal("countryFlag must not rely on Unicode case folding before ASCII validation")
	}
}

// TestNoRawObjectInterpolationInDOMWrites pins WEB_ROADMAP P1.1: each line
// that writes raw HTML to a DOM node must wrap interpolated object fields
// in CSM.esc / CSM.attr / CSM.fmtDate / CSM.timeAgo / CSM.formatSize /
// CSM.formatNumber / CSM.countryFlag, or use a
// pre-built helper (statusBadgeHTML, formatExpiresBadge, ...) that does
// its own escaping. Numeric primitives (count / size / length suffixes)
// are allowed because the API contracts type them as numbers.
//
// The regex is intentionally narrow: it catches "<literal>" + ident.field
// + "<literal>" patterns that immediately surround the interpolation with
// HTML. Multi-step builds where the field is first formatted into a local
// variable get past this lint by design; those cases are caught by the
// per-page tests above.
func TestNoRawObjectInterpolationInDOMWrites(t *testing.T) {
	files := webUISourceFiles(t, "../../ui/static/js/*.js")
	risky := regexp.MustCompile(`\+\s*([a-zA-Z_]\w*\.[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*)\s*\+`)
	allowedWrappers := []string{
		"CSM.esc(", "CSM.attr(", "CSM.fmtDate(", "CSM.timeAgo(",
		"CSM.formatSize(", "CSM.formatNumber(",
		"CSM.countryFlag(", "encodeURIComponent(", "String(",
		"parseInt(", "parseFloat(", "Number(",
	}
	numericSuffixes := []string{
		".length", ".size", ".count", ".total", ".hits", ".event_count",
		".unique_ips", ".blocked_count", ".port_allow_count",
		".allowed_count", ".infra_count", ".port_flood_rules",
		".conn_limit", ".conn_rate_limit", ".deny_ip_limit",
		".blocked_temporary", ".blocked_permanent", ".allow_temporary",
		".blocked_net_count", ".body_bytes", ".total_size",
		".critical_count", ".high_count", ".warning_count",
		".local_score", ".unified_score", ".abuse_score", ".asn",
		".domain_count", ".succeeded", ".failed",
	}
	domToken := regexp.MustCompile(`\.(innerHTML|outerHTML)\s*=`)
	isAllowed := func(line string) bool {
		for _, m := range risky.FindAllStringSubmatch(line, -1) {
			field := m[1]
			ok := false
			for _, suf := range numericSuffixes {
				if strings.HasSuffix(field, suf) {
					ok = true
					break
				}
			}
			if ok {
				continue
			}
			wrapped := false
			for _, w := range allowedWrappers {
				if strings.Contains(line, w+field) {
					wrapped = true
					break
				}
			}
			if !wrapped {
				return false
			}
		}
		return true
	}
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if !domToken.MatchString(line) {
				continue
			}
			if !risky.MatchString(line) {
				continue
			}
			if isAllowed(line) {
				continue
			}
			t.Errorf("%s:%d: DOM write interpolates a field without CSM.esc/CSM.attr/known formatter: %s",
				path, i+1, strings.TrimSpace(line))
		}
	}
}

// TestAllJSFetchesGoThroughCSMRequest pins WEB_ROADMAP P1.2: every page
// script must call the shared CSM.request / CSM.get / CSM.fetch / CSM.poll
// / CSM.post / CSM.delete helpers so the 30s timeout, AbortController, and
// CSRF token wiring stay uniform. csm-core.js is the only file allowed to call
// the global `fetch` builtin directly (it is the wrapper).
func TestAllJSFetchesGoThroughCSMRequest(t *testing.T) {
	files := webUISourceFiles(t, "../../ui/static/js/*.js")
	// `\bfetch\(` would match `CSM.fetch(`, so require a leading
	// non-identifier (or start-of-line / whitespace) before the bareword.
	bareFetch := regexp.MustCompile(`(?:^|[^A-Za-z0-9_.])fetch\s*\(`)
	for _, path := range files {
		if filepath.Base(path) == "csm-core.js" {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if bareFetch.MatchString(line) {
				t.Errorf("%s:%d: raw fetch() call; route through CSM.request / CSM.get / CSM.post / CSM.poll: %s",
					path, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// TestCSMRequestExposesAllowNonOKAndSilent pins WEB_ROADMAP P1.2: the
// shared request helper must accept allowNonOK (settings.js depends on
// inspecting 412 / 422 status codes directly) and silent (CSM.poll
// suppresses the auto-toast so it can surface its own errors).
func TestCSMRequestExposesAllowNonOKAndSilent(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`var allowNonOK = !!options.allowNonOK;`,
		`var silent = !!options.silent;`,
		`if (allowNonOK) {`,
		`if (!silent && !err.csmSessionExpired) csmRequestErrorToast(err);`,
		`delete opts.timeoutMs;`,
		`delete opts.allowNonOK;`,
		`delete opts.silent;`,
		`CSM.get = function(url, options) {`,
		`var opts = Object.assign({}, options || {});`,
		`opts.headers = csmCopyHeaders(opts.headers);`,
		`opts.headers.Accept = 'application/json';`,
		`return CSM.fetch(url, opts);`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("runtime missing CSM.request option fragment %q", fragment)
		}
	}
}

// TestCSMWriteHelpersUseCSMRequest pins the helper stack: POST and DELETE
// must inherit the shared timeout / AbortController path too. They stay
// silent because action handlers already render their own success/failure
// toast messages.
func TestCSMWriteHelpersUseCSMRequest(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, tc := range []struct {
		name        string
		mustHave    []string
		mustNotHave string
	}{
		{
			name: "CSM.post",
			mustHave: []string{
				`return CSM.request(url, {`,
				`method: 'POST',`,
				`'X-CSRF-Token': CSM.csrfToken`,
				`silent: true`,
				`}).then(function(r) { return r.json(); });`,
			},
			mustNotHave: `fetch(`,
		},
		{
			name: "CSM.delete",
			mustHave: []string{
				`method: 'DELETE',`,
				`'X-CSRF-Token': CSM.csrfToken`,
				`silent: true`,
				`return CSM.request(url, opts).then(function(r) { return r.json(); });`,
			},
			mustNotHave: `fetch(`,
		},
	} {
		start := strings.Index(text, tc.name+" = function")
		if start == -1 {
			t.Fatalf("runtime missing %s definition", tc.name)
		}
		end := strings.Index(text[start:], "\n};")
		if end == -1 {
			t.Fatalf("runtime %s has no terminator", tc.name)
		}
		body := text[start : start+end]
		for _, fragment := range tc.mustHave {
			if !strings.Contains(body, fragment) {
				t.Fatalf("runtime %s missing fragment %q", tc.name, fragment)
			}
		}
		if strings.Contains(body, tc.mustNotHave) {
			t.Fatalf("runtime %s must route through CSM.request, not fetch()", tc.name)
		}
	}
}

func TestOptionalJSONErrorCallersStaySilent(t *testing.T) {
	for _, tc := range []struct {
		path      string
		fragments []string
	}{
		{
			path: "../../ui/static/js/layout.js",
			fragments: []string{
				`CSM.request('/api/v1/status', { headers: { Accept: 'application/json' }, allowNonOK: true, silent: true })`,
				`return r.ok ? r.json() : null;`,
			},
		},
		{
			path: "../../ui/static/js/firewall.js",
			fragments: []string{
				`CSM.get('/api/v1/geoip?ip=' + encodeURIComponent(ip), { allowNonOK: true, silent: true })`,
			},
		},
		{
			path: "../../ui/static/js/quarantine.js",
			fragments: []string{
				`CSM.get('/api/v1/quarantine-preview?id=' + encodeURIComponent(id), { allowNonOK: true, silent: true })`,
			},
		},
		{
			path: "../../ui/static/js/threat.js",
			fragments: []string{
				`return CSM.get(url, { allowNonOK: true, silent: true });`,
				`getJSONAllowError('/api/v1/threat/ip?ip='+encodeURIComponent(ip))`,
			},
		},
	} {
		src, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		text := string(src)
		for _, fragment := range tc.fragments {
			if !strings.Contains(text, fragment) {
				t.Fatalf("%s missing silent optional/error-handling fragment %q", tc.path, fragment)
			}
		}
	}
}

func csmPollBody(t *testing.T, text string) string {
	t.Helper()
	pollStart := strings.Index(text, "CSM.poll = function(url, interval, callback, opts) {")
	if pollStart == -1 {
		t.Fatal("runtime missing CSM.poll definition")
	}
	tail := text[pollStart:]
	for _, terminator := range []string{"\n    };\n})();", "\n};"} {
		if pollEnd := strings.Index(tail, terminator); pollEnd != -1 {
			return tail[:pollEnd]
		}
	}
	t.Fatal("runtime CSM.poll has no terminator")
	return ""
}

// TestCSMPollUsesCSMRequest pins WEB_ROADMAP P1.2: the polling utility
// must route its fetch through CSM.request(silent:true) so the 30s
// timeout applies and pollers cannot hang indefinitely on a stuck
// backend.
func TestCSMPollUsesCSMRequest(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	pollBody := csmPollBody(t, text)
	// refresh marks the poll as a data load for "Updated N ago".
	if !strings.Contains(pollBody, "CSM.request(url, { silent: true, refresh: true })") {
		t.Fatal("CSM.poll must route through CSM.request(silent:true)")
	}
	if strings.Contains(pollBody, "fetch((typeof CSM.apiUrl") || strings.Contains(pollBody, "fetch(CSM.apiUrl") {
		t.Fatal("CSM.poll must not call fetch directly anymore")
	}
}

// TestCSMPollHasStateMachineAndSurvivesCallbackThrow pins WEB_ROADMAP
// P1.3: CSM.poll uses an explicit state machine and wraps callback
// invocations in try/catch so a single page's broken handler cannot
// silently kill the next poll cycle. The synchronous-throw path around
// CSM.request also reschedules so a regression in the request helper
// cannot wedge every poller.
func TestCSMPollHasStateMachineAndSurvivesCallbackThrow(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	pollBody := csmPollBody(t, text)
	for _, fragment := range []string{
		`var pollers = [];`,
		`function addPoller(poller) {`,
		`function removePoller(poller) {`,
		`document.addEventListener('visibilitychange', function() {`,
		`snapshot[i].onVisibility();`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("runtime missing poller registry fragment %q", fragment)
		}
	}
	for _, fragment := range []string{
		`var state = 'scheduled';`,
		`var timerSeq = 0;`,
		`var poller = { onVisibility: onVisibility, onPause: onPause, onResume: onResume, onRefreshNow: onRefreshNow, onLiveChange: onLiveChange };`,
		`function clearTimer() {`,
		`function scheduleNext(delayMs, force) {`,
		`if (state === 'stopped' || document.hidden) {`,
		`if (!force && CSM.refresh && !CSM.refresh.enabled) {`,
		`var seq = ++timerSeq;`,
		`timerId = setTimeout(function() { run(seq, !!force); }, delayMs);`,
		`function emit(err, data) {`,
		`try { callback(err, data); } catch (_cbErr) { /* swallow callback throw */ }`,
		`function fail(err) {`,
		`currentInterval = Math.min(currentInterval * 2, maxInterval);`,
		`function run(seq, force) {`,
		`if (seq !== timerSeq) return;`,
		`if (document.hidden) { state = 'idle'; return; }`,
		`state = 'running';`,
		`fail(e);`,
		`emit(null, data);`,
		`} else if (state === 'idle') {`,
		`scheduleNext(100);`,
		`function onPause() {`,
		`function onRefreshNow() {`,
		`scheduleNext(0, true);`,
		`state = 'stopped';`,
		`removePoller(poller);`,
	} {
		if !strings.Contains(pollBody, fragment) {
			t.Fatalf("CSM.poll missing lifecycle fragment %q", fragment)
		}
	}
	// The fetch primitive may only appear via CSM.request, never as a
	// direct fetch() call — pinned by TestCSMPollUsesCSMRequest too, but
	// repeated here so the state-machine test fails if the regression
	// drifts.
	if strings.Contains(pollBody, "fetch(") {
		t.Fatal("CSM.poll must route exclusively through CSM.request")
	}
}

func TestCSMPollVisibilityKeepsBackoffAndInvalidatesQueuedTimers(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	pollBody := csmPollBody(t, string(src))
	visibilityStart := strings.Index(pollBody, "function onVisibility() {")
	if visibilityStart == -1 {
		t.Fatal("CSM.poll missing onVisibility")
	}
	visibilityTail := pollBody[visibilityStart:]
	// onVisibility ends at the next `\n        }\n` whose following
	// line is not part of the same function. With pause/resume helpers,
	// the first such break is the `function onPause` marker.
	visibilityEnd := strings.Index(visibilityTail, "\n        }\n\n        function onPause")
	if visibilityEnd == -1 {
		visibilityEnd = strings.Index(visibilityTail, "\n        }\n\n        addPoller(poller);")
	}
	if visibilityEnd == -1 {
		t.Fatal("CSM.poll onVisibility has no terminator")
	}
	visibilityBody := visibilityTail[:visibilityEnd]
	if strings.Contains(visibilityBody, "currentInterval = baseInterval") {
		t.Fatal("CSM.poll must not reset exponential backoff on tab visibility restore")
	}
	for _, fragment := range []string{
		`clearTimer();`,
		`if (state === 'scheduled') state = 'idle';`,
		`scheduleNext(100);`,
		`if (seq !== timerSeq) return;`,
		`if (document.hidden) { state = 'idle'; return; }`,
	} {
		if !strings.Contains(pollBody, fragment) {
			t.Fatalf("CSM.poll missing visibility safety fragment %q", fragment)
		}
	}
}

// TestMemoryBoundedHandlersPinCaps pins WEB_ROADMAP P1.5: JSON handlers
// that still materialize snapshots carry explicit caps in the source so a
// future refactor cannot silently remove them. The caps are checked by name
// to keep this lint cheap; the runtime tests for each handler live in their
// _test.go siblings.
func TestMemoryBoundedHandlersPinCaps(t *testing.T) {
	for _, tc := range []struct {
		path     string
		fragment string
	}{
		{"../../internal/webui/incident_api.go", "const incidentSnapshotScanCap = 1000"},
		{"../../internal/webui/incident_api.go", "SnapshotPageStatuses(nil, 0, incidentSnapshotScanCap)"},
		{"../../internal/webui/incident_api.go", `w.Header().Set("X-CSM-Truncated", "1")`},
		{"../../internal/webui/modsec_api.go", "modsecFindingsScanCap = 10000"},
		{"../../internal/webui/modsec_api.go", "modsecBlocksMaxAggregates = 50000"},
		{"../../internal/webui/modsec_api.go", "if len(byBlock) >= modsecBlocksMaxAggregates {"},
		{"../../internal/webui/modsec_api.go", `w.Header().Set("X-CSM-Truncated", "1")`},
	} {
		src, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		if !strings.Contains(string(src), tc.fragment) {
			t.Errorf("%s missing memory-cap fragment %q", tc.path, tc.fragment)
		}
	}
}

// TestEveryNamedMutatorRouteEnforcesCSRF checks every mux.Handle entry
// whose Go handler symbol name identifies a mutator
// (apiFix, apiBlock, apiUnblock, apiClear, apiRestore, apiBulkDelete,
// apiReload, apiApply, apiDeny*, apiAllow*, apiRemove*, apiFlush*,
// apiUnban, apiWhitelist*, apiUnwhitelist*, apiSettingsRestart,
// apiHardeningRun, etc.) must be wrapped in requireCSRF. The wrapper
// is a no-op for GET so adding it on a defense-in-depth basis is free.
// Dispatching handlers that serve both GET and POST must enforce CSRF
// before calling the mutating branch. Read-only handlers (apiStats,
// apiList, apiGet*) are explicitly excluded by the heuristic.
func TestEveryNamedMutatorRouteEnforcesCSRF(t *testing.T) {
	src, err := os.ReadFile("../../internal/webui/server.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	settingsSrc, err := os.ReadFile("../../internal/webui/settings_api.go")
	if err != nil {
		t.Fatal(err)
	}
	allText := text + "\n" + string(settingsSrc)
	muxLine := regexp.MustCompile(`mux\.Handle\("[^"]+",\s*(.+)\)\s*(?://.*)?$`)
	mutatorHandler := regexp.MustCompile(`\b(apiFix|apiBulkFix|apiDismissFinding|apiBlockIP|apiUnblockIP|apiUnblockBulk|apiQuarantineRestore|apiQuarantineBulkDelete|apiDBObjectBackupRestore|apiFirewallDenySubnet|apiFirewallAllowIP|apiFirewallRemoveAllow|apiFirewallRemoveSubnet|apiFirewallFlushCphulk|apiFirewallFlush|apiFirewallUnban|apiThreatWhitelistIP|apiThreatUnwhitelistIP|apiThreatBlockIP|apiThreatClearIP|apiThreatTempWhitelistIP|apiThreatBulkAction|apiRulesReload|apiModSecRulesApply|apiModSecRulesEscalation|apiVerifiedBotsApply|apiSuppressions|apiHardeningRun|apiHardeningUndo|apiSettings|apiSettingsRestart|apiFirewallTentativeApply|apiFirewallRollbackConfirm|apiFirewallRollbackRevert|apiImport|apiScanAccount|apiTestAlert|apiPerfFixErrorLog|apiPerfFixDisplayErrors|apiPerfFixWPCron|apiEmailQuarantineAction|apiEmailFlushBackscatter|apiIncidentRouter|apiGeoIPBatch)\b`)
	handlerSymbol := regexp.MustCompile(`s\.(api[A-Za-z0-9]+)`)
	internalCSRF := map[string]string{
		"apiSettings": "s.requireCSRF(http.HandlerFunc(s.apiSettingsPost)).ServeHTTP(w, r)",
	}
	for _, line := range strings.Split(text, "\n") {
		m := muxLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		expr := m[1]
		if !mutatorHandler.MatchString(expr) {
			continue
		}
		if strings.Contains(expr, "requireCSRF(") {
			continue
		}
		hasInternalCSRF := false
		for _, symbol := range handlerSymbol.FindAllStringSubmatch(expr, -1) {
			fragment, ok := internalCSRF[symbol[1]]
			if ok && strings.Contains(allText, fragment) {
				hasInternalCSRF = true
				break
			}
		}
		if !hasInternalCSRF {
			t.Errorf("server.go route missing requireCSRF on mutator handler: %s", strings.TrimSpace(line))
		}
	}
}

// TestCSRFValidatorSkipsAdminBearerAndChecksConstantTime pins the validator
// contract: admin Bearer-auth requests skip CSRF (the token itself proves
// write identity), cookie-auth requests must carry X-CSRF-Token or csrf_token,
// and comparisons use subtle.ConstantTimeCompare.
func TestCSRFValidatorSkipsAdminBearerAndChecksConstantTime(t *testing.T) {
	src, err := os.ReadFile("../../internal/webui/server.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`if s.isAdminBearerAuth(r) {`,
		`!s.isAdminBearerAuth(r) && !s.validateCSRF(r)`,
		`subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1`,
		`if token := r.Header.Get("X-CSRF-Token"); token != "" {`,
		// Form tokens come from the body only; TestCSRFFormTokenMustComeFromTheBody.
		`if token := r.PostFormValue("csrf_token"); token != "" {`,
		`writeRequestError(w, r, "Invalid CSRF token", http.StatusForbidden)`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("server.go missing CSRF validator fragment %q", fragment)
		}
	}
}

// TestCSRFEnforcedAtRuntime exercises the live mux: cookie-authenticated
// POSTs and DELETEs without an X-CSRF-Token or csrf_token field must
// land at 403, never at the wrapped handler. Bearer-authenticated calls
// continue to bypass CSRF because the bearer token is not sent by a
// cross-origin browser form. The table covers
// each mutating API route, including dispatchers that enforce CSRF
// inside their POST branch.
func TestCSRFEnforcedAtRuntime(t *testing.T) {
	const tok = "admin-token"
	s := newTestServer(t, tok)
	mux := s.httpSrv.Handler

	cookie := testBrowserCookie(t, s, tok)

	cases := []struct {
		method string
		path   string
	}{
		{"POST", "/api/v1/fix"},
		{"POST", "/api/v1/fix-bulk"},
		{"POST", "/api/v1/dismiss"},
		{"POST", "/api/v1/block-ip"},
		{"POST", "/api/v1/unblock-ip"},
		{"POST", "/api/v1/unblock-bulk"},
		{"POST", "/api/v1/quarantine-restore"},
		{"POST", "/api/v1/quarantine/bulk-delete"},
		{"POST", "/api/v1/db-object-backup-restore"},
		{"POST", "/api/v1/firewall/deny-subnet"},
		{"POST", "/api/v1/firewall/allow-ip"},
		{"POST", "/api/v1/firewall/remove-allow"},
		{"POST", "/api/v1/firewall/remove-subnet"},
		{"POST", "/api/v1/firewall/cphulk-clear"},
		{"POST", "/api/v1/firewall/flush"},
		{"POST", "/api/v1/firewall/unban"},
		{"POST", "/api/v1/threat/whitelist-ip"},
		{"POST", "/api/v1/threat/unwhitelist-ip"},
		{"POST", "/api/v1/threat/block-ip"},
		{"POST", "/api/v1/threat/block-ip-permanent"},
		{"POST", "/api/v1/threat/clear-ip"},
		{"POST", "/api/v1/threat/temp-whitelist-ip"},
		{"POST", "/api/v1/threat/bulk-action"},
		{"POST", "/api/v1/rules/reload"},
		{"POST", "/api/v1/suppressions"},
		{"DELETE", "/api/v1/suppressions"},
		{"POST", "/api/v1/modsec/rules/apply"},
		{"POST", "/api/v1/modsec/rules/escalation"},
		{"POST", "/api/v1/verified-bots/apply"},
		{"POST", "/api/v1/import"},
		{"POST", "/api/v1/scan-account"},
		{"POST", "/api/v1/test-alert"},
		{"POST", "/api/v1/hardening/run"},
		{"POST", "/api/v1/hardening/apply"},
		{"POST", "/api/v1/hardening/undo"},
		{"POST", "/api/v1/settings/alerts"},
		{"POST", "/api/v1/settings/restart"},
		{"POST", "/api/v1/settings/firewall/tentative-apply"},
		{"POST", "/api/v1/settings/firewall/confirm"},
		{"POST", "/api/v1/settings/firewall/revert"},
		{"POST", "/api/v1/perf/fix-error-log"},
		{"POST", "/api/v1/perf/fix-display-errors"},
		{"POST", "/api/v1/perf/fix-wp-cron"},
		{"POST", "/api/v1/email/quarantine/foo/release"},
		{"DELETE", "/api/v1/email/quarantine/foo"},
		{"POST", "/api/v1/email/queue/flush-backscatter"},
		{"POST", "/api/v1/geoip/batch"},
		{"POST", "/api/v1/incidents/abc/status"},
		{"PUT", "/api/v1/prefs/user"},
		{"PUT", "/api/v1/prefs/views"},
		{"DELETE", "/api/v1/prefs/views"},
		{"POST", "/api/v1/undo/run"},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			body := strings.NewReader(`{}`)
			req := httptest.NewRequest(tc.method, tc.path, body)
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(cookie)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s %s without CSRF token: got %d, want 403", tc.method, tc.path, w.Code)
			}
			if !strings.Contains(w.Body.String(), "Invalid CSRF token") {
				t.Errorf("%s %s without CSRF token: body %q, want CSRF rejection", tc.method, tc.path, w.Body.String())
			}
		})
	}

	// Bearer-auth must bypass CSRF for the same routes (server-to-server
	// callers don't have a way to obtain the cookie-bound CSRF token).
	bearerSample := []struct{ method, path string }{
		{"POST", "/api/v1/fix"},
		{"POST", "/api/v1/threat/whitelist-ip"},
	}
	for _, tc := range bearerSample {
		t.Run("bearer "+tc.method+" "+tc.path, func(t *testing.T) {
			body := strings.NewReader(`{}`)
			req := httptest.NewRequest(tc.method, tc.path, body)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Errorf("Bearer %s %s: got %d, want 400 from wrapped handler", tc.method, tc.path, w.Code)
			}
		})
	}
}

// TestURLStateHelperExposesP21Surface pins WEB_ROADMAP P2.1: CSM.urlState
// must expose get, getAll, set, push, clear, replace, subscribe, and bind so
// page scripts can persist filter state to the URL declaratively. The
// per-input bind is the new affordance: pages call CSM.urlState.bind to
// wire a search / select to a query string key without writing custom
// load+sync code.
func TestURLStateHelperExposesP21Surface(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`get: function(key) {`,
		`getAll: function() {`,
		`set: function(params, opts) {`,
		`push: function(params, opts) {`,
		`clear: function(keys, opts) {`,
		`replace: function(params, opts) {`,
		`subscribe: function(fn) {`,
		`bind: function(opts) {`,
		`window.addEventListener('popstate', handler);`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("runtime missing CSM.urlState fragment %q", fragment)
		}
	}
}

func TestURLStateBindKeepsQueryAuthoritative(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`function hasURLValue(value) {`,
		`return value !== undefined && value !== null && String(value) !== '';`,
		`function stateValue(state, defaults, name) {`,
		`if (own(state, name)) return state[name] == null ? '' : String(state[name]);`,
		`if (el.value !== desired) {`,
		`el.dispatchEvent(new Event(eventName(el), { bubbles: true }));`,
		`var unsubscribePopstate = CSM.urlState.subscribe(function(state) { applyState(state); });`,
		`if (applying) return;`,
		`if (l.cancel) l.cancel();`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("runtime missing URL-state authority fragment %q", fragment)
		}
	}
}

func TestURLStateBindUsesChangeForDateInputs(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`var type = String(el.type || '').toLowerCase();`,
		`type === 'date'`,
		`type === 'datetime-local'`,
		`return 'change';`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("runtime missing date input URL-state event fragment %q", fragment)
		}
	}
}

// TestAuditAndThreatPagesBindSearchToURLState pins WEB_ROADMAP P2.1: the
// two pages that previously had zero URL state (audit, threat) now
// persist their search input through CSM.urlState.bind so operators can
// bookmark and share filtered views.
func TestAuditAndThreatPagesBindSearchToURLState(t *testing.T) {
	for _, tc := range []struct{ path, fragment string }{
		{
			"../../ui/static/js/audit.js",
			`q: document.getElementById('audit-search'),`,
		},
		{
			"../../ui/static/js/threat.js",
			`q: document.getElementById('attackers-search'),`,
		},
	} {
		src, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), tc.fragment) {
			t.Errorf("%s missing URL-state bind fragment %q", tc.path, tc.fragment)
		}
	}
}

// TestAccountAndIncidentTabsUseCSMTable pins WEB_ROADMAP P2.2: tables
// that previously rendered as plain HTML (account findings / quarantine
// / history tabs, incident correlated tab) now mount through CSM.Table
// so sort / per-page / state persistence use the same helper as the
// other CSM tables.
func TestAccountAndIncidentTabsUseCSMTable(t *testing.T) {
	for _, tc := range []struct{ path, tableID, stateKey string }{
		{"../../ui/static/js/account.js", "account-findings-table", "csm-account-findings"},
		{"../../ui/static/js/account.js", "account-quarantine-table", "csm-account-quarantine"},
		{"../../ui/static/js/account.js", "account-history-table", "csm-account-history"},
		// v2: the selection column shifted the saved sort column index.
		{"../../ui/static/js/incident.js", "incidents-correlated-table", "csm-incidents-correlated-v2"},
	} {
		src, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)
		if !strings.Contains(text, `id="`+tc.tableID+`"`) {
			t.Errorf("%s missing table id %q", tc.path, tc.tableID)
		}
		if !strings.Contains(text, `tableId: '`+tc.tableID+`'`) {
			t.Errorf("%s missing CSM.Table init for %q", tc.path, tc.tableID)
		}
		if !strings.Contains(text, `stateKey: '`+tc.stateKey+`'`) {
			t.Errorf("%s missing stateKey %q", tc.path, tc.stateKey)
		}
	}
}

func TestSharedTableSortReordersDOMRows(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`this._orderRows();`,
		`document.createDocumentFragment()`,
		`fragment.appendChild(item.row);`,
		`if (item.detail) fragment.appendChild(item.detail);`,
		`this.tbody.appendChild(fragment);`,
		`getAttribute('data-sort')`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("table.js missing DOM sort-order fragment %q", fragment)
		}
	}
}

func TestAccountTablesUseSortableNumericColumns(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/account.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`data-sort="' + CSM.severity(f.severity).rank + '"`,
		`data-sort="' + size + '"`,
		`data-sort="' + CSM.severity(e.severity).rank + '"`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("account.js missing numeric sort fragment %q", fragment)
		}
	}
}

func TestIncidentCSMTableDoesNotShadowServerPagination(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/incident.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`perPage: 0`,
		`search: false`,
		`controls: false`,
		`persistPerPage: false`,
		`data-sort="' + CSM.severity(inc.severity).rank + '"`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("incident.js missing server-pagination-safe CSM.Table fragment %q", fragment)
		}
	}

	table, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	tableText := string(table)
	for _, fragment := range []string{
		`this.perPage = typeof opts.perPage === 'number' ? opts.perPage : 25;`,
		`if (opts.controls === false)`,
		`if (!this.controlsEl) return;`,
		`opts.persistPerPage !== false`,
		`state.search && opts.search !== false && opts.searchId`,
	} {
		if !strings.Contains(tableText, fragment) {
			t.Errorf("table.js missing server-pagination support fragment %q", fragment)
		}
	}
}

func TestSharedTableCanSearchByRowAttribute(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`searchAttr: 'data-search'`,
		`if (opts.searchAttr) {`,
		`rowText = rows[i].getAttribute(opts.searchAttr) || '';`,
		`String(rowText || '').toLowerCase()`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("table.js missing searchAttr fragment %q", fragment)
		}
	}
}

// TestAutoRefreshPillWired pins WEB_ROADMAP P2.3: the shared CSM.refresh
// module exposes enabled / lastFetchAt / bump / manual / setEnabled,
// CSM.request bumps the timestamp on every successful response, CSM.poll
// gates on enabled, the layout template carries the pill + buttons, and
// layout.js wires them up.
func TestAutoRefreshPillWired(t *testing.T) {
	js, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	for _, fragment := range []string{
		`CSM.refresh = (function() {`,
		`var STORAGE_KEY = 'csm-autorefresh';`,
		`enabled = raw !== 'off';`,
		`function createInterval(fn, interval, opts) {`,
		`bump: function() {`,
		`manual: function() {`,
		`interval: function(fn, interval, opts) {`,
		`setEnabled: function(next, opts) {`,
		`window.dispatchEvent(new CustomEvent('csm:refresh-toggle'`,
		// Only data loads bump; ui/refreshpill_test.js drives which requests count.
		`if (dataLoad && CSM.refresh) CSM.refresh.bump();`,
		`if (!force && CSM.refresh && !CSM.refresh.enabled) { state = 'idle'; return; }`,
		`function onPause() {`,
		`function onResume() {`,
		`function onRefreshNow() {`,
		`scheduleNext(0, true);`,
		`window.addEventListener('csm:refresh-toggle', function(ev) {`,
		`window.addEventListener('csm:refresh-now', function() {`,
		`snapshot[i].onRefreshNow();`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("runtime missing CSM.refresh fragment %q", fragment)
		}
	}

	layoutJS, err := os.ReadFile("../../ui/static/js/layout.js")
	if err != nil {
		t.Fatal(err)
	}
	layoutText := string(layoutJS)
	for _, fragment := range []string{
		`var pill = document.getElementById('csm-refresh-pill');`,
		`nowBtn.addEventListener('click', function() { CSM.refresh.manual(); });`,
		`toggleBtn.addEventListener('click', function() { CSM.refresh.setEnabled(!CSM.refresh.enabled); });`,
		`window.addEventListener('csm:refresh-bump', paintAge);`,
		`return 'Updated ' + diff + 's ago';`,
		`toggleBtn.setAttribute('aria-label', enabled ? 'Pause auto-refresh' : 'Resume auto-refresh');`,
	} {
		if !strings.Contains(layoutText, fragment) {
			t.Fatalf("layout.js missing refresh-pill fragment %q", fragment)
		}
	}

	layout, err := os.ReadFile("../../ui/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	layoutHTML := string(layout)
	for _, fragment := range []string{
		`id="csm-refresh-pill"`,
		`id="csm-refresh-age"`,
		`Never updated`,
		`id="csm-refresh-now"`,
		`id="csm-refresh-toggle"`,
		`aria-label="Pause auto-refresh"`,
	} {
		if !strings.Contains(layoutHTML, fragment) {
			t.Fatalf("layout.html missing refresh-pill id %q", fragment)
		}
	}
}

func TestAutoRefreshDataIntervalsUseSharedToggle(t *testing.T) {
	allowedDirectSetInterval := map[string]bool{
		"csm-format.js": true, // relative timestamp labels
		"findings.js":   true, // per-finding countdown labels
		"layout.js":     true, // refresh-age label tick
		"settings.js":   true, // firewall rollback countdown
		"undo.js":       true, // undo banner countdown label
	}
	for _, path := range webUISourceFiles(t, "../../ui/static/js/*.js") {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !strings.Contains(string(src), "setInterval(") {
			continue
		}
		base := filepath.Base(path)
		if !allowedDirectSetInterval[base] {
			t.Errorf("%s starts a data refresh interval outside CSM.refresh.interval", path)
		}
	}
}

// TestSharedExportTableWired pins WEB_ROADMAP P2.4: pages that
// previously had no CSV/JSON export (hardening, performance, account
// per-tab, ModSec rules) now expose a dropdown wired to CSM.exportTable.
// Audit page migrated off its bespoke exporter onto the same helper.
// Pages with their own export rows keep a stable filename prefix so
// downloaded files are recognizable.
func TestSharedExportTableWired(t *testing.T) {
	cases := []struct {
		path        string
		jsFragments []string
	}{
		{
			"../../ui/static/js/audit.js",
			[]string{`CSM.exportTable(_auditExportRows(),`, `'csm-audit'`},
		},
		{
			"../../ui/static/js/hardening.js",
			[]string{`CSM.exportTable(_hardeningExportRows,`, `'csm-hardening'`, `_hardeningExportCols`},
		},
		{
			"../../ui/static/js/performance.js",
			[]string{`CSM.exportTable(rows, _perfExportCols,`, `'csm-performance'`, `_perfLastFindings = findings;`, `path:     perfFindingPath(f)`},
		},
		{
			"../../ui/static/js/account.js",
			[]string{`CSM.exportTable(rows, _accountExportCols[currentTab]`, `'csm-account-' + currentTab`},
		},
		{
			"../../ui/static/js/modsec-rules.js",
			[]string{`CSM.exportTable(rows, _modsecRulesExportCols,`, `'csm-modsec-rules'`, `currentRuleEnabled(r)`, `hits_24h`},
		},
	}
	for _, tc := range cases {
		src, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		text := string(src)
		for _, fragment := range tc.jsFragments {
			if !strings.Contains(text, fragment) {
				t.Errorf("%s missing export fragment %q", tc.path, fragment)
			}
		}
	}

	// Templates must expose the dropdown so the JS handler has something
	// to bind against.
	tmplCases := []struct{ path string }{
		{"../../ui/templates/hardening.html"},
		{"../../ui/templates/performance.html"},
		{"../../ui/templates/account.html"},
		{"../../ui/templates/modsec-rules.html"},
	}
	for _, tc := range tmplCases {
		src, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		text := string(src)
		for _, want := range []string{
			`data-export="csv"`,
			`data-export="json"`,
			`data-bs-toggle="dropdown"`,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing export dropdown hook %q", tc.path, want)
			}
		}
	}
}

func TestSharedExportTableEscapesSpreadsheetFormulaCells(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatalf("read runtime: %v", err)
	}
	text := string(src)
	for _, want := range []string{
		`function csmCSVCell(value)`,
		`/^[\t\r\n=+\-@]/.test(val)`,
		`/^\s+[=+\-@]/.test(val)`,
		`val = "'" + val;`,
		`obj[col.key] = row[col.key] != null ? row[col.key] : '';`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("runtime missing CSV export guard fragment %q", want)
		}
	}
}

// TestBulkHelperWired pins WEB_ROADMAP P2.5: csm-ui.js exposes CSM.bulk
// with the documented surface (selectedValues / selectedCount / clear /
// refresh, labelTemplate-driven button copy, indeterminate select-all)
// and quarantine.js drives its bulk bar through it.
func TestBulkHelperWired(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/csm-ui.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	for _, fragment := range []string{
		`CSM.bulk = function(opts) {`,
		`var selectAllSelector = opts.selectAllSelector || '';`,
		`function resolveSelectAll() {`,
		`return cb.offsetParent !== null;`,
		`function visible() {`,
		`return all().filter(isVisible);`,
		`return visible().filter(function(cb) { return cb.checked; });`,
		`var total = visible().length;`,
		`selectAll.indeterminate = (n > 0 && n < total);`,
		`visible().forEach(function(cb) { cb.checked = v; });`,
		`setButtonLabel(b.el, b.labelTemplate.replace(/\{n\}/g, n));`,
		`btn.insertBefore(icon, btn.firstChild);`,
		`b.el.disabled = (n === 0);`,
		`b.el.classList.toggle('d-none', n === 0);`,
		`if (cb.dataset.csmBulkBound === '1') return;`,
		`function bindSelectAllListener() {`,
		`if (selectAllEl.dataset.csmBulkSelectAllBound === '1') return;`,
		`selectedValues: function() {`,
		`selectedCount: function() {`,
		`clear: function() {`,
		`refresh: function() {`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("csm-ui.js missing CSM.bulk fragment %q", fragment)
		}
	}

	q, err := os.ReadFile("../../ui/static/js/quarantine.js")
	if err != nil {
		t.Fatal(err)
	}
	qText := string(q)
	emptyIdx := strings.Index(qText, `if (!files || files.length === 0) {`)
	if emptyIdx < 0 {
		t.Fatal("quarantine.js missing empty quarantine branch")
	}
	emptyUpdateIdx := strings.Index(qText[emptyIdx:], `updateBulkRestore();`)
	emptyReturnIdx := strings.Index(qText[emptyIdx:], `return;`)
	if emptyUpdateIdx < 0 || emptyReturnIdx < 0 || emptyUpdateIdx > emptyReturnIdx {
		t.Fatal("quarantine.js must repaint bulk buttons before returning from the empty quarantine branch")
	}
	for _, fragment := range []string{
		`_quarBulk = CSM.bulk({`,
		`if (!_quarBulk && !selectAll && !document.querySelector('.q-cb')) {`,
		`btn.disabled = true;`,
		`rowCheckboxSelector: '.q-cb',`,
		`selectAllSelector: '#q-select-all',`,
		`labelTemplate: 'Restore {n} file(s)'`,
		`labelTemplate: 'Delete {n} file(s)'`,
		`if (_quarBulk) _quarBulk.refresh();`,
		`_quarBulk.selectedValues();`,
	} {
		if !strings.Contains(qText, fragment) {
			t.Fatalf("quarantine.js missing CSM.bulk fragment %q", fragment)
		}
	}
}

// TestAuditPageHasFilterPack pins WEB_ROADMAP P3.1: audit page exposes
// an action-type dropdown and from/to date inputs, both wired to
// CSM.Table (action via filters[], date via rowFilter) and persisted
// to URL state through CSM.urlState.bind.
func TestAuditPageHasFilterPack(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/audit.html")
	if err != nil {
		t.Fatal(err)
	}
	tmplText := string(tmpl)
	for _, fragment := range []string{
		`id="audit-action-filter"`,
		`id="audit-from"`,
		`id="audit-to"`,
		`<option value="block_ip">Block IP</option>`,
		`<option value="dismiss">Dismiss</option>`,
	} {
		if !strings.Contains(tmplText, fragment) {
			t.Fatalf("audit.html missing P3.1 filter fragment %q", fragment)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/audit.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`data-action="' + CSM.attr(e.action`,
		`data-audit-ts="' + CSM.attr(e.timestamp`,
		`function populateAuditActionFilter(entries) {`,
		`var current = CSM.urlState.get('action') || select.value || '';`,
		`var opt = document.createElement('option');`,
		`addOption(current);`,
		`populateAuditActionFilter(entries);`,
		`function auditURLInputs(fromInput, toInput) {`,
		`CSM.urlState.bind({ inputs: auditURLInputs(_auditFromInput, _auditToInput) });`,
		`var from = _auditFromInput ? CSM.prefs.dayBoundary(_auditFromInput.value, false) : null;`,
		`var to = _auditToInput ? CSM.prefs.dayBoundary(_auditToInput.value, true) : null;`,
		`if (to !== null && ts >= to) return false;`,
		`filters: [{ id: 'audit-action-filter', attr: 'data-action' }],`,
		`rowFilter: _auditDateInRange`,
		`function _auditDateInRange(row) {`,
		`_auditTable.currentPage = 1;`,
		`action: document.getElementById('audit-action-filter'),`,
		`from: fromInput,`,
		`to: toInput`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("audit.js missing P3.1 fragment %q", fragment)
		}
	}
	if strings.Contains(jsText, `select.value = current`) {
		t.Fatal("audit.js must let URL-state binding set the action select after CSM.Table listeners are installed")
	}

	table, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	tText := string(table)
	for _, fragment := range []string{
		`this.rowFilter = opts.rowFilter || null;`,
		`if (typeof self.rowFilter === 'function' && !self.rowFilter(item.row)) {`,
	} {
		if !strings.Contains(tText, fragment) {
			t.Fatalf("table.js missing rowFilter hook %q", fragment)
		}
	}
}

// TestAccountPerTabFilters pins WEB_ROADMAP P3.2: each account tab
// renders its own toolbar (search + severity / check / date filters
// scoped per tab) and feeds them into CSM.Table via filters[] and the
// rowFilter hook so users can drill into just one severity or a
// specific window.
func TestAccountPerTabFilters(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/account.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(js)
	for _, fragment := range []string{
		`id="account-findings-search"`,
		`id="account-findings-sev"`,
		`id="account-findings-check"`,
		`id="account-quarantine-search"`,
		`id="account-history-search"`,
		`id="account-history-sev"`,
		`id="account-history-from"`,
		`id="account-history-to"`,
		`data-index="' + i + '" data-severity="' + CSM.severity(f.severity).level + '"`,
		`data-severity="' + CSM.severity(e.severity).level + '"`,
		`data-check="' + CSM.attr(f.check || '') + '"`,
		`data-path="' + CSM.attr(quarantined[q].original_path || '') + '"`,
		`data-timestamp="' + CSM.attr(e.timestamp || '') + '"`,
		`{ id: 'account-findings-sev',   attr: 'data-severity' }`,
		`{ id: 'account-findings-check', attr: 'data-check' }`,
		`{ id: 'account-history-sev', attr: 'data-severity' }`,
		`searchAttr: 'data-path'`,
		`var from = fromEl ? CSM.prefs.dayBoundary(fromEl.value, false) : null;`,
		`var to = toEl ? CSM.prefs.dayBoundary(toEl.value, true) : null;`,
		`rowFilter: _inRange`,
		`function _filteredRowsForTab(tab, rows) {`,
		`tabTables[tab]`,
		`table.filteredRows`,
		`_filteredRowsForTab('findings', cachedData.findings || [])`,
		`_filteredRowsForTab('quarantine', cachedData.quarantined || [])`,
		`_filteredRowsForTab('history', cachedData.history || [])`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("account.js missing P3.2 fragment %q", fragment)
		}
	}
}

// TestQuarantinePageHasFilterPack pins WEB_ROADMAP P3.3: quarantine
// page exposes account / detector / date-range filters in addition to
// the existing path search, all persisted to URL via CSM.urlState.bind.
// Account and detector dropdowns are populated from observed rows so
// the lists stay aligned to actual quarantine contents.
func TestQuarantinePageHasFilterPack(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/quarantine.html")
	if err != nil {
		t.Fatal(err)
	}
	tmplText := string(tmpl)
	for _, fragment := range []string{
		`id="quarantine-account-filter"`,
		`id="quarantine-source-filter"`,
		`id="quarantine-from"`,
		`id="quarantine-to"`,
	} {
		if !strings.Contains(tmplText, fragment) {
			t.Fatalf("quarantine.html missing P3.3 filter fragment %q", fragment)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/quarantine.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`function _quarAccount(f) {`,
		`if (f.account) return f.account;`,
		`function _quarDetectorFromReason(reason) {`,
		`var accounts = Object.create(null), detectors = Object.create(null);`,
		`_resetQuarTable();`,
		`_populateQuarFilterOptions(files || []);`,
		`_bindQuarURLState(fromEl, toEl);`,
		`data-path="' + CSM.attr(f.original_path || '') + '" data-account="' + CSM.attr(acct) + '"`,
		`data-source="' + CSM.attr(det) + '"`,
		`data-quar-ts="' + CSM.attr(f.quarantined_at || '') + '"`,
		`data-timestamp="'+CSM.attr(f.quarantined_at || '')+'"`,
		`var from = fromEl ? CSM.prefs.dayBoundary(fromEl.value, false) : null;`,
		`var to = toEl ? CSM.prefs.dayBoundary(toEl.value, true) : null;`,
		`if (to !== null && ts >= to) return false;`,
		`searchAttr: 'data-path',`,
		`{ id: 'quarantine-account-filter', attr: 'data-account' },`,
		`{ id: 'quarantine-source-filter',  attr: 'data-source' }`,
		`rowFilter: _inRange`,
		`if (_quarBulk) _quarBulk.refresh();`,
		`_bindQuarDateFilters(fromEl, toEl);`,
		`account: document.getElementById('quarantine-account-filter'),`,
		`source: document.getElementById('quarantine-source-filter'),`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("quarantine.js missing P3.3 fragment %q", fragment)
		}
	}
	if strings.Contains(jsText, `86400000`) || strings.Contains(jsText, `new Date(fromEl.value + 'T00:00:00')`) {
		t.Fatal("quarantine.js must use validated calendar-day bounds instead of fixed 24-hour date math")
	}
	if strings.Contains(jsText, `data-time-ago="'+CSM.attr(f.quarantined_at`) {
		t.Fatal("quarantine.js must not use data-time-ago for absolute local timestamp cells")
	}
}

// TestEmailQuarantineToolbar pins WEB_ROADMAP P3.4, carried into the Held
// mail tab: search and a kind filter over the merged list, and bulk
// release+delete of malware via CSM.bulk. The page range replaced the
// pane's own date inputs. Search scope is limited to from/to/subject
// through searchAttr so badges and table chrome don't pollute matches.
func TestEmailQuarantineToolbar(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/email.html")
	if err != nil {
		t.Fatal(err)
	}
	tmplText := string(tmpl)
	for _, fragment := range []string{
		`id="email-held-search"`,
		`id="email-held-filter"`,
		`id="email-quar-bulk-release"`,
		`id="email-quar-bulk-delete"`,
	} {
		if !strings.Contains(tmplText, fragment) {
			t.Fatalf("email.html missing P3.4 fragment %q", fragment)
		}
	}
	for _, banned := range []string{`id="email-quar-from"`, `id="email-quar-to"`} {
		if strings.Contains(tmplText, banned) {
			t.Fatalf("email.html still has %q; the page range scopes held mail", banned)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`tableId: 'email-held-table',`,
		`searchId: 'email-held-search',`,
		`searchAttr: 'data-search',`,
		`filters: [{ id: 'email-held-filter', attr: 'data-kind' }],`,
		`onRender: function() { _emailQuarBulk.refresh(); }`,
		`rowCheckboxSelector: '.email-quar-cb',`,
		`selectAllSelector: '#email-quar-select-all',`,
		`labelTemplate: 'Release {n} message(s)' }`,
		`labelTemplate: 'Delete {n} message(s)' }`,
		`tr.setAttribute('data-kind', e.kind);`,
		`held.setAttribute('data-timestamp', e.at || '');`,
		`tr.setAttribute('data-search', [from, to.join(' '), m.forwarder, m.subject].join(' ').toLowerCase());`,
		`CSM.urlState.bind({`,
		`email_held_q: document.getElementById('email-held-search'),`,
		`email_held_kind: document.getElementById('email-held-filter')`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("email.js missing P3.4 fragment %q", fragment)
		}
	}
	if strings.Contains(jsText, `tr.setAttribute('data-timestamp'`) {
		t.Fatal("held mail rows must not use data-timestamp; CSM.initTimeAgo rewrites matching elements")
	}
}

// TestThreatAttackersFilterPack pins WEB_ROADMAP P3.5: threat
// intelligence top-attackers table gains country, verdict, and
// last-seen date-range filters in addition to the existing search.
// Country dropdown is populated from observed rows.
func TestThreatAttackersFilterPack(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/threat.html")
	if err != nil {
		t.Fatal(err)
	}
	tmplText := string(tmpl)
	for _, fragment := range []string{
		`id="attackers-country"`,
		`id="attackers-verdict"`,
		`id="attackers-from"`,
		`id="attackers-to"`,
		`<option value="malicious">Malicious</option>`,
		`<option value="clean">Clean</option>`,
	} {
		if !strings.Contains(tmplText, fragment) {
			t.Fatalf("threat.html missing P3.5 fragment %q", fragment)
		}
	}
	if strings.Contains(tmplText, `<option value="benign">`) {
		t.Fatal("threat verdict filter must use the API's clean verdict value, not benign")
	}

	js, err := os.ReadFile("../../ui/static/js/threat.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`data-country="'+CSM.attr((r.country||'').toUpperCase())+'"`,
		`data-verdict="'+CSM.attr((r.verdict||'').toLowerCase())+'"`,
		`data-last-seen="'+CSM.attr(r.last_seen||'')+'"`,
		`function attackerURLInputs(countrySel, fromEl, toEl) {`,
		`function populateAttackerCountryFilter(rows) {`,
		`var selected = CSM.urlState.get('country') || countrySel.value || '';`,
		`Object.keys(countries).sort(CSM.compareText).forEach(addCountry);`,
		`var countrySel = populateAttackerCountryFilter(data || []);`,
		`{ id: 'attackers-country', attr: 'data-country' },`,
		`{ id: 'attackers-verdict', attr: 'data-verdict' }`,
		`var from = fromEl ? CSM.prefs.dayBoundary(fromEl.value, false) : null;`,
		`var to = toEl ? CSM.prefs.dayBoundary(toEl.value, true) : null;`,
		`if (to !== null && ts >= to) return false;`,
		`rowFilter: _attackerInRange`,
		`country: countrySel,`,
		`verdict: document.getElementById('attackers-verdict'),`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("threat.js missing P3.5 fragment %q", fragment)
		}
	}
	if strings.Contains(jsText, `86400000`) || strings.Contains(jsText, `new Date(fromEl.value + 'T00:00:00')`) {
		t.Fatal("threat.js must use validated calendar-day bounds instead of fixed 24-hour date math")
	}
	emptyIdx := strings.Index(jsText, `if(!data||data.length===0){`)
	if emptyIdx < 0 {
		t.Fatal("threat.js missing no-attack-data branch")
	}
	emptyBody := jsText[emptyIdx:]
	emptyBindIdx := strings.Index(emptyBody, `_bindAttackerURLState(countrySel, fromEl, toEl);`)
	emptyReturnIdx := strings.Index(emptyBody, `return;`)
	if emptyBindIdx < 0 || emptyReturnIdx < 0 || emptyBindIdx > emptyReturnIdx {
		t.Fatal("threat.js must bind top-attackers URL state before returning from the empty-data branch")
	}
}

// TestModSecBlocksBulkToggle pins WEB_ROADMAP P3.7: blocked-IPs tab on
// the ModSecurity page gains per-row checkboxes (keyed by rule_id) and
// a bulk-disable button wired through CSM.bulk + the existing
// /api/v1/modsec/rules/apply endpoint.
func TestModSecBlocksBulkToggle(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/modsec.html")
	if err != nil {
		t.Fatal(err)
	}
	tmplText := string(tmpl)
	for _, fragment := range []string{
		`id="modsec-bulk-disable"`,
		`Disable Selected`,
	} {
		if !strings.Contains(tmplText, fragment) {
			t.Fatalf("modsec.html missing P3.7 fragment %q", fragment)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/modsec.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`function modsecRuleID(ruleID) {`,
		`if (id < 9900000 || id > 9900999) return null;`,
		`function selectedModSecRuleIDs(values) {`,
		`if (!values && _modsecBulk) values = _modsecBulk.selectedValues();`,
		`if (cb.offsetParent === null) return;`,
		`id="modsec-select-all"`,
		`class="form-check-input modsec-block-cb"`,
		`data-rule="' + CSM.attr(selectableRuleText) + '"`,
		`rowCheckboxSelector: '.modsec-block-cb:not(:disabled)',`,
		`selectAllSelector: '#modsec-select-all',`,
		`valueAttr: 'data-rule',`,
		`if (_modsecBulk) _modsecBulk.refresh();`,
		`onChange: function(count, values) { syncModSecBulkButton(modsecBulkBtn, values); }`,
		`CSM.get('/api/v1/modsec/rules', { silent: true })`,
		`if (id !== null && rule.enabled === false) disabledSet[id] = true;`,
		`rules.forEach(function(id) { disabledSet[id] = true; });`,
		`return CSM.post('/api/v1/modsec/rules/apply', { disabled: disabled });`,
		`if (!data.ok) {`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("modsec.js missing P3.7 fragment %q", fragment)
		}
	}
	for _, bad := range []string{
		`data-rule="' + CSM.attr(b.rule_id || '') + '"`,
		`CSM.post('/api/v1/modsec/rules/apply', { disabled: rules })`,
		`var ruleSet = {};`,
	} {
		if strings.Contains(jsText, bad) {
			t.Fatalf("modsec.js still contains unsafe P3.7 fragment %q", bad)
		}
	}
}

// TestSettingsPageUsesQueryStringDeepLink pins WEB_ROADMAP P3.8: the
// settings page navigates between sections via ?section= so bookmarks
// and external links land on the right section without a reload. The
// legacy #hash form still resolves on first load so old links keep
// working.
func TestSettingsPageUsesQueryStringDeepLink(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/settings.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`item.href = sectionHref(s.id);`,
		`loadSection(s.id, {urlMode: "push"});`,
		`CSM.urlState.push({section: id}, opts);`,
		`CSM.urlState.set({section: id}, opts);`,
		`CSM.urlState.get("section")`,
		`url.hash = "";`,
		`loadSection(target, {urlMode: "replace", refresh: true});`,
		`loadSection(target, {urlMode: "none"});`,
		`loadSection(currentSection, {urlMode: "replace"});`,
		`confirmLeaveIfDirty().then(function () {`,
		`pendingPopstateSection = next || currentSection;`,
		`pendingPopstateSection = next;`,
		`if (popstateConfirmOpen) {`,
		`const target = pendingPopstateSection;`,
		`window.addEventListener("popstate", function () {`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("settings.js missing P3.8 fragment %q", fragment)
		}
	}
	if strings.Contains(text, `item.href = "#" + s.id;`) {
		t.Fatal("settings.js still renders hash-only section links; use ?section=")
	}
	// loadSection() must no longer unconditionally write to
	// window.location.hash; the legacy assignment lives only in the
	// CSM-unavailable fallback branch.
	if strings.Contains(text, "window.location.hash = \"#\" + id;\n\n        const panel") {
		t.Fatal("settings.js still always writes #hash on section change; move to CSM.urlState")
	}
}

func TestSettingsAsyncDialogsDoNotReenter(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/settings.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`let pendingLeaveConfirm = null;`,
		`if (pendingLeaveConfirm) return pendingLeaveConfirm;`,
		`pendingLeaveConfirm = CSM.confirm("You have unsaved changes in this section. Discard them?", { danger: true, okLabel: "Discard" })`,
		`let pendingPopstateSection = null;`,
		`let popstateConfirmOpen = false;`,
		`pendingPopstateSection = next || currentSection;`,
		`popstateConfirmOpen = true;`,
		`pendingPopstateSection = null;`,
		`popstateConfirmOpen = false;`,
		`let tentativeApplyRunning = false;`,
		`if (tentativeApplyRunning || saving) return;`,
		`tentativeApplyRunning = true;`,
		`tentativeApplyRunning = false;`,
		`let revertRollbackRunning = false;`,
		`if (revertRollbackRunning) return;`,
		`revertRollbackRunning = true;`,
		`revertRollbackRunning = false;`,
		`if (confirmRollbackRunning) return;`,
		`confirmRollbackRunning = true;`,
		`confirmRollbackRunning = false;`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("settings.js missing async dialog reentry guard fragment %q", fragment)
		}
	}
}

// TestSettingsSaveDisablesFormAndAlignsRestartBadge pins audit item 15.
// Three races/inconsistencies were possible while saving a settings
// section: (1) only the Save button was disabled during the POST round
// trip, so edits typed mid-flight were clobbered by the post-save reload
// and Discard/tentative-apply could fire a duplicate If-Match submit;
// (2) the header "Applies live"/"Restart required" badge was driven by
// the static section-level restart_hint, which can contradict the
// runtime config.Diff result (pending_restart) shown in the banner;
// (3) renderForm rendered both the top restart banner and a separate
// in-panel "restart required" alert for the same fact.
func TestSettingsSaveDisablesFormAndAlignsRestartBadge(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/settings.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)

	// (1) Whole-form busy lock during save + reentry guard.
	for _, fragment := range []string{
		`function setPanelBusy(busy)`,
		`panel.querySelectorAll("input, select, textarea, button")`,
		`let saving = false;`,
		`if (saving) return;`,
		`saving = true;`,
		`setPanelBusy(true);`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("settings.js missing save-race guard fragment %q", fragment)
		}
	}

	// (2) Header badge sourced from runtime pending_restart and the
	// global pending_sections list, not the static restart_hint, so it
	// can never claim "Applies live" while the banner says restart
	// required.
	for _, fragment := range []string{
		`function restartBadgeForData(data)`,
		`if (data.pending_restart) return {cls: "bg-orange-lt", text: "Restart required"};`,
		`if (pendingSectionNames(data.pending_sections).length > 0) return {cls: "bg-orange-lt", text: "Restart pending"};`,
		`return {cls: "bg-green-lt", text: "Applies live"};`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("settings.js missing runtime-aligned restart badge fragment %q", fragment)
		}
	}
	pendingIdx := strings.Index(text, `if (pendingSectionNames(data.pending_sections).length > 0)`)
	hintIdx := strings.Index(text, `if (data.section && data.section.restart_hint)`)
	greenIdx := strings.Index(text, `return {cls: "bg-green-lt", text: "Applies live"};`)
	if pendingIdx < 0 || hintIdx < 0 || greenIdx < 0 || pendingIdx >= hintIdx || hintIdx >= greenIdx {
		t.Error("settings.js must check global pending_sections before restart_hint and green Applies live")
	}
	if strings.Contains(text, `data.section.restart_hint ? "bg-orange-lt" : "bg-green-lt"`) {
		t.Error("settings.js still derives the restart badge from the static restart_hint guess")
	}

	// (3) Single restart notice: the duplicate in-panel alert is gone,
	// leaving the top settings-banner as the only restart notice.
	if strings.Contains(text, "Running daemon still uses previous values until restart.") {
		t.Error("settings.js still renders a second in-panel restart notice; consolidate to the banner")
	}
}

// TestModSecRulesFailuresHandledInCatch pins audit item 16. CSM.post
// rejects non-OK HTTP responses, so a failed escalation toggle or rule
// apply never reached the success handler's `else { data.error }` /
// `data.rolled_back` branch -- those were dead, and the surviving
// `.catch` stringified the Error object ("Error: " + e renders the
// Error's own "Error: <msg>", a double prefix) and, for apply, left the
// optimistic toggle state in place. The fix normalises a non-ok body
// into a thrown rejection so one `.catch` handles every failure
// (rejected non-OK and 200 ok:false alike), uses e.message, and resyncs
// the table on a failed apply after reverting staged toggle state.
func TestModSecRulesFailuresHandledInCatch(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/modsec-rules.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)

	for _, fragment := range []string{
		`if (!data.ok) throw new Error(data.error || 'unknown');`,
		`'Failed to update escalation for rule ' + id + ': ' + (e && e.message ? e.message : 'unknown')`,
		`'Apply failed: ' + (e && e.message ? e.message : 'unknown')`,
		`function resetPendingToggleState() {`,
		"resetPendingToggleState();\n            _pendingChanges = {};",
		"_originalEnabled = {};\n    _pendingChanges = {};",
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("modsec-rules.js missing failure-handling fragment %q", fragment)
		}
	}

	for _, banned := range []string{
		`'Error: ' + e`, // double-prefixed Error stringification
		`var msg = 'Apply failed: ' + (data.error`, // dead success-handler else
		`if (data.rolled_back) msg +=`,             // dead rolled_back branch
	} {
		if strings.Contains(text, banned) {
			t.Errorf("modsec-rules.js still contains dead/broken failure path %q", banned)
		}
	}
}

// TestPollersStopBeforeRestartAndStaySilent pins audit item 17. Two
// auto-refresh hygiene bugs caused storms. (1) dashboard.js re-added its
// poll and chart intervals on every visibilitychange (and at init then
// again on the first visible) without stopping the prior ones, so each
// tab switch stacked another fetch loop against the daemon. (2) The
// polled firewall loaders fetched with a non-silent CSM.get, so a failed
// poll both auto-toasted (CSM.request) and rendered an inline loadError,
// and the toast repeated every refresh cycle. The fix makes both restart
// paths stop-before-start, every created dashboard interval is tracked for
// cleanup, and the polled component/firewall loaders are silent so their
// inline errors are the only error surface.
func TestPollersStopBeforeRestartAndStaySilent(t *testing.T) {
	dash, err := os.ReadFile("../../ui/static/js/dashboard.js")
	if err != nil {
		t.Fatal(err)
	}
	dashText := string(dash)
	for _, fragment := range []string{
		"function _startPolling() {",
		"_stopIntervals();\n        // Fast cadence",
		"function _startChartIntervals() {",
		"_stopChartIntervals();\n        // Refresh charts every 60 seconds",
		"try { loadComponents(); } catch(e) { console.error('loadComponents:', e); }",
		"CSM.get('/api/v1/components', { silent: true })",
	} {
		if !strings.Contains(dashText, fragment) {
			t.Errorf("dashboard.js missing interval stop-before-start fragment %q", fragment)
		}
	}
	// The shared refresh timers pause and resume with the tab. A page handler
	// of its own restarted a second set of timers and reloaded even while
	// auto-refresh was paused.
	for _, page := range []string{"dashboard.js", "email.js", "performance.js"} {
		src, readErr := os.ReadFile("../../ui/static/js/" + page)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if strings.Contains(string(src), "'visibilitychange'") {
			t.Errorf("%s registers its own visibilitychange handler", page)
		}
	}
	// After consolidation the chart interval-creation pushes live only in
	// _startChartIntervals (timeline+attack, trend, components) and the
	// priority-queue helper -- four in total. The duplicated visibilitychange
	// block is gone.
	if n := strings.Count(dashText, "_chartIntervals.push("); n != 4 {
		t.Errorf("dashboard.js has %d _chartIntervals.push calls, want 4 (chart restart still duplicated or component poller untracked)", n)
	}
	allIntervals := strings.Count(dashText, "CSM.refresh.interval(")
	trackedIntervals := strings.Count(dashText, "_trackInterval(CSM.refresh.interval(") +
		strings.Count(dashText, "_chartIntervals.push(CSM.refresh.interval(")
	if allIntervals != trackedIntervals {
		t.Errorf("dashboard.js tracks %d of %d CSM.refresh.interval calls", trackedIntervals, allIntervals)
	}
	if strings.Contains(dashText, "CSM.refresh.interval(loadComponents") {
		t.Error("dashboard.js still starts the components poller without tracking it")
	}

	fw, err := os.ReadFile("../../ui/static/js/firewall.js")
	if err != nil {
		t.Fatal(err)
	}
	fwText := string(fw)
	for _, fragment := range []string{
		`CSM.get('/api/v1/firewall/status', {silent: true})`,
		`CSM.get('/api/v1/firewall/subnets', {silent: true})`,
		`CSM.get('/api/v1/blocked-ips', {silent: true})`,
		`CSM.get('/api/v1/firewall/allowed', {silent: true})`,
		`CSM.get('/api/v1/threat/whitelist', {silent: true})`,
		`CSM.get(currentAuditURL(), {silent: true})`,
	} {
		if !strings.Contains(fwText, fragment) {
			t.Errorf("firewall.js polled loader missing silent option: %q", fragment)
		}
	}
	for _, fragment := range []string{
		`CSM.loadError(document.getElementById('fw-status'), loadStatus, {`,
		`CSM.loadError(document.getElementById('subnet-content'), loadSubnets, {`,
		`CSM.loadError(document.getElementById('blocked-content'), loadBlocked, {`,
		`CSM.loadError(document.getElementById('allowed-content'), loadAllowed, {`,
		`CSM.loadError(document.getElementById('whitelist-content'), loadWhitelist, {`,
		`CSM.loadError(document.getElementById('fw-audit-content'), loadAudit, {`,
	} {
		if !strings.Contains(fwText, fragment) {
			t.Errorf("firewall.js polled loader missing inline loadError: %q", fragment)
		}
	}
}

// TestValidatorsTightenedAndTimestampParseShared pins audit item 18.
// CSM.validateIP accepted any colon string as IPv6 (e.g. ":::::"), the
// firewall block form skipped CIDR validation entirely (so "/99" or
// "1.2.3.4/abc" reached the backend), and five pages each inlined the
// same "YYYY-MM-DD HH:MM:SS" -> ISO regex before new Date(), which only
// worked by luck when the value was already RFC3339. The fix gives
// validateIP a real IPv6 grammar, adds a shared CSM.validateCIDR used by
// the firewall form, and routes every timestamp parse through one shared
// CSM.parseTimestamp helper that owns the normalisation regex.
func TestValidatorsTightenedAndTimestampParseShared(t *testing.T) {
	csrf, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	csrfText := string(csrf)
	for _, fragment := range []string{
		`CSM.parseTimestamp = function(raw)`,
		`CSM.validateCIDR = function(s)`,
		`function isValidIPv6(`,
		`function isValidIPv4(`,
		`var ts = CSM.parseTimestamp(dateStr);`, // timeAgo now uses the shared helper
	} {
		if !strings.Contains(csrfText, fragment) {
			t.Errorf("runtime missing item-18 fragment %q", fragment)
		}
	}
	if strings.Contains(csrfText, `/^[0-9a-fA-F:]+$/.test(s)`) {
		t.Error("runtime still uses the loose any-colons IPv6 check; tighten validateIP")
	}

	// The "$1T$2" normalisation regex must live in exactly one place
	// (CSM.parseTimestamp) instead of being copy-pasted across pages.
	var n int
	for _, path := range webUISourceFiles(t, "../../ui/static/js/*.js") {
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		n += strings.Count(string(b), `'$1T$2'`)
	}
	if n != 1 {
		t.Errorf("found %d inline $1T$2 timestamp regexes across the Web UI, want 1 (shared CSM.parseTimestamp)", n)
	}
	for _, name := range []string{"threat.js", "email.js", "audit.js", "account.js", "quarantine.js"} {
		b, readErr := os.ReadFile("../../ui/static/js/" + name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !strings.Contains(string(b), "CSM.parseTimestamp(raw)") {
			t.Errorf("%s should parse timestamps via CSM.parseTimestamp", name)
		}
	}

	fw, err := os.ReadFile("../../ui/static/js/firewall.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fw), `if (!CSM.validateCIDR(target))`) {
		t.Error("firewall.js block form must validate a subnet target with CSM.validateCIDR")
	}
	if !strings.Contains(string(fw), `} else if (!CSM.validateIP(target)) {`) {
		t.Error("firewall.js block form must still validate non-subnet targets with CSM.validateIP")
	}
	for _, fragment := range []string{
		`if (CSM.validateIP(target)) return target;`,
		`if (target.indexOf('/') > 0) {`,
		`if (CSM.validateIP(base)) return base;`,
		`if (target.indexOf('.') >= 0 && target.indexOf(':') > 0) {`,
		`if (CSM.validateIP(ipv4)) return ipv4;`,
	} {
		if !strings.Contains(string(fw), fragment) {
			t.Errorf("firewall.js IP lookup extraction missing fragment %q", fragment)
		}
	}

	incident, err := os.ReadFile("../../ui/static/js/incident.js")
	if err != nil {
		t.Fatal(err)
	}
	incidentText := string(incident)
	if !strings.Contains(incidentText, `var isIP = CSM.validateIP(query);`) {
		t.Error("incident.js search should classify IP queries only through CSM.validateIP")
	}
	if strings.Contains(incidentText, `query.indexOf(':') >= 0`) {
		t.Error("incident.js search still treats any colon-containing query as an IP")
	}
}

// TestAuditTimestampsExportISOAndSurviveTimeAgo pins audit item 19. The
// server already caps the audit feed (see TestReadUIAuditLogLimit), so the
// remaining defects are client-side. (1) The CSV/JSON export read the time
// column's rendered text, which is the relative "3h ago" string, making the
// exported timestamp useless for a compliance record. (2) The row carried
// data-timestamp on the <tr>, and the global initTimeAgo loop sets
// textContent on every [data-timestamp] element every 60s -- on a <tr> that
// wipes all of its <td> cells (the same trap item 2 fixed for quarantine
// rows). The fix moves the row's filter key to data-audit-ts, keeps the
// inner span's data-timestamp for relative display plus an explicit
// absolute title, and exports the raw ISO timestamp from that span.
func TestAuditTimestampsExportISOAndSurviveTimeAgo(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/audit.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`data-audit-ts="' + CSM.attr(e.timestamp || '') + '"`, // row filter key off [data-timestamp]
		`data-timestamp="' + CSM.attr(e.timestamp || '') + '"`,
		`var raw = row.getAttribute('data-audit-ts') || '';`, // date filter reads the new attr
		`title="' + CSM.attr(CSM.fmtDate(e.timestamp)) + '"`, // explicit absolute time on hover
		`cells[0].querySelector('[data-timestamp]')`,         // export reads the raw ISO, not "3h ago"
		`var timeISO = (tsSpan && tsSpan.getAttribute('data-timestamp')) || cells[0].textContent.trim();`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("audit.js missing item-19 fragment %q", fragment)
		}
	}
	if strings.Contains(text, `row.getAttribute('data-timestamp')`) {
		t.Error("audit.js still filters on the <tr> data-timestamp the global timeAgo loop overwrites")
	}
	if strings.Contains(text, `<tr data-action="' + CSM.attr(e.action || '') + '" data-timestamp=`) {
		t.Error("audit rows still carry data-timestamp on <tr>, so initTimeAgo can wipe their cells")
	}

	table, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	tableText := string(table)
	for _, fragment := range []string{
		`cellA.querySelector('[data-timestamp]')`,
		`cellB.querySelector('[data-timestamp]')`,
		`return asc ? tsA.localeCompare(tsB) : tsB.localeCompare(tsA);`,
	} {
		if !strings.Contains(tableText, fragment) {
			t.Errorf("table.js missing timestamp sort fragment %q", fragment)
		}
	}
}

// TestAccessibilityModalFocusAndLogin pins audit item 20. (A) The shared
// confirm/prompt modal had no role, aria-modal, accessible name, or
// description, so assistive tech could not announce it as a dialog. (B)
// The command palette and shortcuts-help overlays had fake focus traps
// that just re-focused one element on Tab instead of cycling the dialog's
// focusables the way detailPanel already did; that cycle is now a shared
// CSM.focusTrap helper all three use. (C) The login form had no
// submit/loading state, so a slow login round-trip invited a double
// submit. (D) The shortcuts overlay hardcoded a dark palette, rendering a
// dark box in light mode; it now uses the shared --csm-* theme tokens.
func TestAccessibilityModalFocusAndLogin(t *testing.T) {
	layout, err := os.ReadFile("../../ui/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	layoutText := string(layout)
	for _, fragment := range []string{
		`id="csm-confirm-modal"`,
		`role="alertdialog"`,
		`aria-modal="true"`,
		`aria-labelledby="csm-confirm-title"`,
		`aria-describedby="csm-confirm-body"`,
		`id="csm-confirm-title"`,
	} {
		if !strings.Contains(layoutText, fragment) {
			t.Errorf("layout.html confirm modal missing ARIA fragment %q", fragment)
		}
	}

	csmui, err := os.ReadFile("../../ui/static/js/csm-ui.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(csmui), `CSM.focusTrap = function(container, e)`) {
		t.Error("csm-ui.js must expose a shared CSM.focusTrap helper")
	}
	if !strings.Contains(string(csmui), `CSM.focusTrap(panelEl, e)`) {
		t.Error("detailPanel should route its Tab handling through the shared CSM.focusTrap")
	}
	if !strings.Contains(string(csmui), `button:not([disabled]):not([tabindex="-1"])`) {
		t.Error("CSM.focusTrap should exclude controls deliberately removed from the Tab order")
	}

	toast, err := os.ReadFile("../../ui/static/js/toast.js")
	if err != nil {
		t.Fatal(err)
	}
	toastText := string(toast)
	if !strings.Contains(toastText, `modal.setAttribute('role', 'alertdialog');`) {
		t.Error("toast.js must restore the alertdialog role that Bootstrap Modal overwrites on show")
	}
	if strings.Count(toastText, `restoreAlertDialogRoleAfterShow(modal);`) != 2 {
		t.Error("CSM.confirm and CSM.prompt should both restore the alertdialog role after Bootstrap shows the modal")
	}

	palette, err := os.ReadFile("../../ui/static/js/palette.js")
	if err != nil {
		t.Fatal(err)
	}
	paletteText := string(palette)
	if !strings.Contains(paletteText, `CSM.focusTrap(overlay, ev)`) {
		t.Error("palette.js Tab handling should use the shared CSM.focusTrap, not a single-element refocus")
	}
	if !strings.Contains(paletteText, `row.tabIndex = -1;`) {
		t.Error("palette result rows should stay out of the Tab order so the shared trap keeps focus on the search input")
	}

	shortcuts, err := os.ReadFile("../../ui/static/js/shortcuts.js")
	if err != nil {
		t.Fatal(err)
	}
	shortcutsText := string(shortcuts)
	if !strings.Contains(shortcutsText, `CSM.focusTrap(_helpOverlay, e)`) {
		t.Error("shortcuts.js Tab handling should use the shared CSM.focusTrap")
	}
	if !strings.Contains(shortcutsText, `var(--csm-bg-card)`) {
		t.Error("shortcuts help overlay should theme its surface with --csm-* tokens")
	}
	if strings.Contains(shortcutsText, `background:#1e293b`) {
		t.Error("shortcuts help overlay still hardcodes a dark background, breaking light mode")
	}

	loginHTML, err := os.ReadFile("../../ui/templates/login.html")
	if err != nil {
		t.Fatal(err)
	}
	loginHTMLText := string(loginHTML)
	for _, fragment := range []string{`id="login-form"`, `id="login-submit"`} {
		if !strings.Contains(loginHTMLText, fragment) {
			t.Errorf("login.html missing %q for the submit-state hook", fragment)
		}
	}
	loginJS, err := os.ReadFile("../../ui/static/js/login.js")
	if err != nil {
		t.Fatal(err)
	}
	loginJSText := string(loginJS)
	for _, fragment := range []string{`getElementById('login-form')`, `btn.disabled = true;`} {
		if !strings.Contains(loginJSText, fragment) {
			t.Errorf("login.js missing submit-lock fragment %q", fragment)
		}
	}
}

// TestNoCrossTemplateDuplicateIDs pins WEB_ROADMAP P4.1: prior audit
// found duplicate element IDs across templates (audit-search /
// audit-content in firewall+audit, lookup-form / lookup-ip /
// lookup-result in firewall+threat, rules-table / rules-tbody in
// rules+modsec-rules). Each page loads independently so no live
// breakage existed, but the dup IDs were a known foot-gun for
// future SPA work. After P4.1 each ID lives on only one template;
// cross-template collisions fail the test.
func TestNoCrossTemplateDuplicateIDs(t *testing.T) {
	files, err := filepath.Glob("../../ui/templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	idRe := regexp.MustCompile(`\bid=["']([a-zA-Z0-9_-]+)["']`)
	// owners[id] = path that first declared it; second declaration is
	// the regression.
	owners := map[string]string{}
	collisions := []string{}
	// IDs that legitimately appear in layout.html and every page (e.g.
	// shared modal / toast containers). Allowlisted to keep the lint
	// focused on page-scope IDs.
	allow := map[string]bool{
		"csm-confirm-modal": true, "csm-confirm-body": true,
		"csm-confirm-ok": true, "csm-confirm-cancel": true,
	}
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)
		seenInFile := map[string]bool{}
		for _, m := range idRe.FindAllStringSubmatch(text, -1) {
			id := m[1]
			if allow[id] {
				continue
			}
			if seenInFile[id] {
				continue
			}
			seenInFile[id] = true
			if prev, ok := owners[id]; ok && prev != path {
				collisions = append(collisions, id+" in "+filepath.Base(prev)+" and "+filepath.Base(path))
			} else {
				owners[id] = path
			}
		}
	}
	if len(collisions) > 0 {
		for _, c := range collisions {
			t.Errorf("duplicate cross-template id: %s", c)
		}
	}
}

func TestTemplateLabelsReferenceExistingIDs(t *testing.T) {
	files, err := filepath.Glob("../../ui/templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	idRe := regexp.MustCompile(`\bid=["']([a-zA-Z0-9_-]+)["']`)
	labelRe := regexp.MustCompile(`<label\b[^>]*\bfor=["']([a-zA-Z0-9_-]+)["']`)
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)
		ids := map[string]bool{}
		for _, m := range idRe.FindAllStringSubmatch(text, -1) {
			ids[m[1]] = true
		}
		for _, m := range labelRe.FindAllStringSubmatch(text, -1) {
			if !ids[m[1]] {
				t.Errorf("%s label for %q has no matching id", filepath.Base(path), m[1])
			}
		}
	}
}

// TestPhase4A11yPatchesPresent pins WEB_ROADMAP P4.2: account tab
// buttons carry aria-controls, the active tab labels the tabpanel, threat
// select-all has an aria-label, performance findings region is aria-busy
// with a terminal error state, error toasts promote to role=alert +
// aria-live=assertive, and the shared detail panel traps Tab focus while open.
func TestPhase4A11yPatchesPresent(t *testing.T) {
	for _, tc := range []struct{ path, fragment string }{
		{"../../ui/templates/account.html", `aria-controls="account-tab-content"`},
		{"../../ui/templates/account.html", `id="account-tabbtn-findings"`},
		// Not a live region: TestOnlyStatusMessagesAreLiveRegions.
		{"../../ui/templates/account.html", `role="tabpanel" aria-labelledby="account-tabbtn-findings" tabindex="0"`},
		{"../../ui/static/js/account.js", `content.setAttribute('aria-labelledby', activeID);`},
		{"../../ui/templates/threat.html", `id="select-all-attackers" aria-label="Select all visible attackers"`},
		{"../../ui/templates/performance.html", `id="perf-findings" aria-busy="true"`},
		{"../../ui/static/js/performance.js", `setFindingsBusy(true);`},
		{"../../ui/static/js/performance.js", `findingsEl.setAttribute('aria-busy', busy ? 'true' : 'false');`},
		{"../../ui/static/js/performance.js", `renderPerformanceError(err);`},
		{"../../ui/static/js/toast.js", `toast.setAttribute('role', type === 'error' ? 'alert' : 'status');`},
		{"../../ui/static/js/toast.js", `toast.setAttribute('aria-live', type === 'error' ? 'assertive' : 'polite');`},
		{"../../ui/static/js/csm-ui.js", `if (e.key === 'Tab' && panelEl) {`},
		{"../../ui/static/js/csm-ui.js", `if (e.shiftKey && document.activeElement === first) {`},
		{"../../ui/static/js/csm-ui.js", `if (!container.contains(document.activeElement)) {`},
	} {
		src, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), tc.fragment) {
			t.Errorf("%s missing P4.2 fragment %q", tc.path, tc.fragment)
		}
	}
}

// TestRulesImportStateHasInFlightUX pins WEB_ROADMAP P4.4: the rules
// page "Import State" upload now disables its label and surfaces
// "Importing..." text with aria-busy while the POST is in flight, and
// always restores the label after success / failure / parse error.
func TestRulesImportStateHasInFlightUX(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/rules.js")
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := os.ReadFile("../../ui/templates/rules.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`label.classList.add('disabled');`,
		`label.setAttribute('aria-busy', 'true');`,
		`label.setAttribute('aria-disabled', 'true');`,
		`input.disabled = true;`,
		`labelText.textContent = 'Importing...';`,
		`function restore() {`,
		`input.disabled = false;`,
		`labelText.textContent = origText || 'Import State';`,
		`}).finally(restore);`,
		`reader.onerror = function() {`,
		`} catch(ex) {`,
		`} finally {`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("rules.js missing P4.4 fragment %q", fragment)
		}
	}
	if strings.Contains(text, `label.textContent =`) {
		t.Fatal("rules.js must not replace the whole import label; that detaches the file input while an import is in flight")
	}
	for _, fragment := range []string{
		`data-import-label-icon`,
		`data-import-label-text`,
	} {
		if !strings.Contains(string(tmpl), fragment) {
			t.Fatalf("rules.html missing import label fragment %q", fragment)
		}
	}
}

// TestShortcutsHelpGrouped pins WEB_ROADMAP P5.5: the ? help overlay
// now renders shortcuts grouped by context ("General", "Navigate",
// "Findings page") so operators scan by what they're trying to do,
// not by the keystroke alphabet. Overlay also carries role=dialog +
// aria-modal so screen readers announce it correctly.
func TestShortcutsHelpGrouped(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/shortcuts.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`var _shortcutGroups = [`,
		`label: 'General',`,
		`label: 'Navigate',`,
		`label: 'Findings page',`,
		`for (var g = 0; g < _shortcutGroups.length; g++) {`,
		`_helpOverlay.setAttribute('role', 'dialog');`,
		`_helpOverlay.setAttribute('aria-modal', 'true');`,
		`_helpOverlay.setAttribute('aria-labelledby', 'csm-shortcuts-title');`,
		`title.id = 'csm-shortcuts-title';`,
		`var groupHeader = document.createElement('h4');`,
		`table.setAttribute('aria-labelledby', groupID);`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("shortcuts.js missing P5.5 fragment %q", fragment)
		}
	}
	if strings.Contains(text, "var _descriptions = [") {
		t.Fatal("shortcuts.js still uses flat _descriptions; switch to grouped _shortcutGroups")
	}
}

func TestShortcutsHelpModalFocusContract(t *testing.T) {
	src, err := os.ReadFile("../../ui/static/js/shortcuts.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, fragment := range []string{
		`var _helpReturnFocus = null;`,
		`_helpOverlay.tabIndex = -1;`,
		`_helpReturnFocus = document.activeElement;`,
		`_helpOverlay.focus();`,
		`_helpReturnFocus.focus();`,
		`if (e.key === 'Tab') {`,
		`if (_helpOverlay) CSM.focusTrap(_helpOverlay, e);`,
		`if (_helpOverlay && document.activeElement !== _helpOverlay) {`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("shortcuts.js missing modal focus fragment %q", fragment)
		}
	}

	helpVisibleIdx := strings.Index(text, `if (_helpVisible) {`)
	inputGuardIdx := strings.Index(text, `if (_isInputFocused()) {`)
	if helpVisibleIdx < 0 || inputGuardIdx < 0 {
		t.Fatal("shortcuts.js missing help-visible or input-focus guard")
	}
	if helpVisibleIdx > inputGuardIdx {
		t.Fatal("shortcuts.js must handle the visible modal before the input-focus guard so focus cannot escape behind it")
	}
}

// TestIdleWatchersCollapsed pins the fix for the noisy
// Components matrix: idle rows (attached watcher, no events in the 7d
// lookback) collapse behind a <details> summary instead of taking up
// dashboard real estate next to degraded / ok rows.
func TestIdleWatchersCollapsed(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/dashboard.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`if (row.status === 'idle') {`,
		`var nonIdle = [];`,
		`var idle = [];`,
		`'<details class="csm-idle-watchers`,
		`no events in 7 days`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("dashboard.js missing idle-watcher fragment %q", fragment)
		}
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	if !strings.Contains(cssText, ".csm-idle-watchers > summary {") {
		t.Fatal("csm.css missing .csm-idle-watchers summary styling")
	}
	rules := parseCSSRules(cssText)
	if got := cssDeclaration(t, rules, ".csm-idle-watchers > summary::marker", "content"); got != `""` {
		t.Fatalf("idle watcher summary native marker content = %q, want empty", got)
	}
	if got := cssDeclaration(t, rules, ".csm-idle-watchers > summary::-webkit-details-marker", "display"); got != "none" {
		t.Fatalf("idle watcher summary WebKit marker display = %q, want none", got)
	}
}

// TestRefreshManualHasFallback pins the fix for the
// dead-Refresh-button bug: CSM.refresh.manual must either dispatch the
// event (when at least one subscriber is registered) or fall back to a
// full window.location.reload so pages that fetch data once at load
// never leave the operator wondering why the icon spun without effect.
// The static-asset check is conservative; the contract is enforced by
// requiring the reload literal, the subscribers counter, the
// onRefresh helper, and the cross-IIFE _bumpSubscriber bridge from
// CSM.poll so pollers do not get treated as no-subscriber pages.
func TestRefreshManualHasFallback(t *testing.T) {
	js, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`var subscribers = 0;`,
		`if (subscribers === 0) {`,
		`window.location.reload();`,
		`onRefresh: function(fn)`,
		`_bumpSubscriber: function() { subscribers++; changeAuto(1); }`,
		`_dropSubscriber: function() { subscribers = Math.max(0, subscribers - 1); changeAuto(-1); }`,
		`CSM.refresh._bumpSubscriber()`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("runtime missing refresh-fallback fragment %q", fragment)
		}
	}

	// The pages from the bug report should wire onRefresh so they
	// refresh in-place instead of reloading, preserving filter state.
	for _, path := range []string{"quarantine.js", "audit.js", "firewall.js"} {
		body, readErr := os.ReadFile("../../ui/static/js/" + path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !strings.Contains(string(body), "CSM.refresh.onRefresh(") {
			t.Fatalf("%s does not register a refresh-now handler", path)
		}
	}

	tableJS, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	tableText := string(tableJS)
	for _, fragment := range []string{
		`function csmTableListen(tbl, el, eventName, fn)`,
		`tbl._listeners.push({ el: el, eventName: eventName, fn: fn });`,
		`CSM.Table.prototype.destroy = function() {`,
		`l.el.removeEventListener(l.eventName, l.fn);`,
		`if (CSM._tableInstances[j] === this) CSM._tableInstances.splice(j, 1);`,
	} {
		if !strings.Contains(tableText, fragment) {
			t.Fatalf("table.js missing refresh teardown fragment %q", fragment)
		}
	}

	for _, tc := range []struct {
		path      string
		fragments []string
	}{
		{
			path: "../../ui/static/js/audit.js",
			fragments: []string{
				`var _auditURLUnbind = null;`,
				`resetAuditTable();`,
				`_auditTable = new CSM.Table({`,
				`_auditURLUnbind = CSM.urlState.bind({ inputs: auditURLInputs(_auditFromInput, _auditToInput) });`,
			},
		},
		{
			path: "../../ui/static/js/quarantine.js",
			fragments: []string{
				`if (typeof _quarTable.destroy === 'function') _quarTable.destroy();`,
			},
		},
		{
			path: "../../ui/static/js/firewall.js",
			fragments: []string{
				`var _fwTables = {};`,
				`function resetFirewallTable(name, controlsId)`,
				`resetFirewallTable('blocked', 'blocked-table-controls');`,
				`_fwTables.audit = new CSM.Table({`,
			},
		},
	} {
		body, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(body)
		for _, fragment := range tc.fragments {
			if !strings.Contains(text, fragment) {
				t.Fatalf("%s missing refresh teardown fragment %q", tc.path, fragment)
			}
		}
	}
}

// TestToolbarFilterHasBoundedFlexWidth pins the toolbar filter sizing contract:
// Bootstrap form controls default to width:100%, while data-derived option
// labels can be longer than the intended toolbar slot. Filters need explicit
// flex sizing plus a max width so they stay inline without overflowing.
func TestToolbarFilterHasBoundedFlexWidth(t *testing.T) {
	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	filterRule := cssRule(t, cssText, `.csm-toolbar__filter`)
	assertCSSDeclaration(t, filterRule, "flex", "0 1 auto")
	assertCSSDeclaration(t, filterRule, "width", "auto")
	assertCSSDeclaration(t, filterRule, "min-width", "140px")
	assertCSSDeclaration(t, filterRule, "max-width", "220px")

	dateRule := cssRule(t, cssText, `.csm-toolbar__filter[type="date"]`)
	assertCSSDeclaration(t, dateRule, "min-width", "160px")
}

func cssRule(t *testing.T, cssText, selector string) string {
	t.Helper()

	rulePattern := regexp.MustCompile(regexp.QuoteMeta(selector) + `\s*\{([^}]*)\}`)
	match := rulePattern.FindStringSubmatch(cssText)
	if len(match) != 2 {
		t.Fatalf("csm.css missing rule for %s", selector)
	}
	return match[1]
}

func assertCSSDeclaration(t *testing.T, rule, property, value string) {
	t.Helper()

	declarationPattern := regexp.MustCompile(`(?:^|;)\s*` + regexp.QuoteMeta(property) + `\s*:\s*` + regexp.QuoteMeta(value) + `\s*(?:;|$)`)
	if !declarationPattern.MatchString(rule) {
		t.Fatalf("CSS rule %q missing %s: %s", rule, property, value)
	}
}

// TestCSPScriptPolicyStrict pins WEB_ROADMAP P6.3: the runtime CSP keeps
// executable scripts same-origin only. Templates may carry inert JSON data
// blocks, but not inline executable script bodies.
func TestCSPScriptPolicyStrict(t *testing.T) {
	csp := webUISecurityHeader(t, "Content-Security-Policy")
	directives := parseCSPDirectives(csp)
	scriptSrc, ok := directives["script-src"]
	if !ok {
		t.Fatalf("CSP header missing script-src directive: %q", csp)
	}
	if len(scriptSrc) != 1 || scriptSrc[0] != "'self'" {
		t.Fatalf("script-src = %q, want exactly ['self']", strings.Join(scriptSrc, " "))
	}

	for _, name := range []string{"script-src", "script-src-elem", "script-src-attr"} {
		if sources, ok := directives[name]; ok {
			assertCSPDirectiveHasNoScriptRelaxation(t, name, sources)
		}
	}

	for _, p := range webUISourceFiles(t, "../../ui/templates/*.html") {
		assertNoInlineExecutableScripts(t, p)
	}

	styleTagCreation := regexp.MustCompile(`document\.createElement\(\s*['"]style['"]\s*\)`)
	for _, p := range webUISourceFiles(t, "../../ui/static/js/*.js") {
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if styleTagCreation.Match(src) {
			t.Fatalf("%s creates a runtime <style> tag; keep static styles in csm.css", p)
		}
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".csm-kbd-selected {") {
		t.Fatal("csm.css missing .csm-kbd-selected rule lifted from shortcuts.js")
	}
}

func TestCSPStylePolicyStrict(t *testing.T) {
	csp := webUISecurityHeader(t, "Content-Security-Policy")
	directives := parseCSPDirectives(csp)
	styleSrc, ok := directives["style-src"]
	if !ok {
		t.Fatalf("CSP header missing style-src directive: %q", csp)
	}
	if len(styleSrc) != 1 || styleSrc[0] != "'self'" {
		t.Fatalf("style-src = %q, want exactly ['self']", strings.Join(styleSrc, " "))
	}

	for _, name := range []string{"style-src", "style-src-elem", "style-src-attr"} {
		if sources, ok := directives[name]; ok {
			assertCSPDirectiveHasNoStyleRelaxation(t, name, sources)
		}
	}

	for _, p := range webUISourceFiles(t, "../../ui/templates/*.html") {
		assertNoInlineStyleElements(t, p)
	}
}

func webUISecurityHeader(t *testing.T, name string) string {
	t.Helper()

	rr := httptest.NewRecorder()
	handler := (&Server{}).securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/dashboard", nil))

	value := rr.Header().Get(name)
	if value == "" {
		t.Fatalf("missing %s header", name)
	}
	return value
}

func parseCSPDirectives(csp string) map[string][]string {
	directives := make(map[string][]string)
	for _, rawDirective := range strings.Split(csp, ";") {
		fields := strings.Fields(strings.TrimSpace(rawDirective))
		if len(fields) == 0 {
			continue
		}
		directives[strings.ToLower(fields[0])] = fields[1:]
	}
	return directives
}

func assertCSPDirectiveHasNoScriptRelaxation(t *testing.T, name string, sources []string) {
	t.Helper()

	for _, source := range sources {
		switch source {
		case "'unsafe-inline'", "'unsafe-eval'":
			t.Fatalf("%s must not allow %s", name, source)
		}
		if strings.Contains(source, "*") {
			t.Fatalf("%s must not allow wildcard source %s", name, source)
		}
	}
}

func assertCSPDirectiveHasNoStyleRelaxation(t *testing.T, name string, sources []string) {
	t.Helper()

	for _, source := range sources {
		switch source {
		case "'unsafe-inline'", "'unsafe-hashes'":
			t.Fatalf("%s must not allow %s", name, source)
		}
	}
}

func assertNoInlineExecutableScripts(t *testing.T, path string) {
	t.Helper()

	body := readTemplateSource(t, path)
	root, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "script") {
			attrs := htmlNodeAttrs(n)
			if src, hasSrc := attrs["src"]; hasSrc {
				if !strings.HasPrefix(src, "/static/js/") {
					t.Errorf("%s contains non-static script source %q", path, src)
				}
			} else if !isAllowedNonExecutableScriptType(attrs["type"]) {
				t.Errorf("%s contains inline executable <script> tag", path)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
}

func assertNoInlineStyleElements(t *testing.T, path string) {
	t.Helper()

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	root, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "style") {
			t.Errorf("%s contains inline <style> tag", path)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
}

func htmlNodeAttrs(n *html.Node) map[string]string {
	attrs := make(map[string]string, len(n.Attr))
	for _, attr := range n.Attr {
		attrs[strings.ToLower(attr.Key)] = strings.TrimSpace(attr.Val)
	}
	return attrs
}

func isAllowedNonExecutableScriptType(scriptType string) bool {
	return strings.EqualFold(strings.TrimSpace(scriptType), "application/json")
}

// TestResponsivePolish pins WEB_ROADMAP P6.1: firewall config tables
// are wrapped in table-responsive so they don't overflow on phones,
// and the topbar's chatty pills visually hide their labels below 576px
// so the action buttons stay reachable while live status text remains
// available to assistive tech.
func TestResponsivePolish(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/firewall.html")
	if err != nil {
		t.Fatal(err)
	}
	tmplText := string(tmpl)
	for _, fragment := range []string{
		`<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="fw-config-table">`,
		`<div class="table-responsive"><table class="table table-vcenter card-table table-sm" id="fw-config-table2">`,
	} {
		if !strings.Contains(tmplText, fragment) {
			t.Fatalf("firewall.html missing P6.1 responsive wrap %q", fragment)
		}
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	for _, fragment := range []string{
		`@media (max-width: 575.98px) {`,
		`#csm-sse-pill .csm-sse-pill__label,`,
		`#csm-refresh-pill {`,
		`position: absolute !important;`,
		`clip: rect(0, 0, 0, 0) !important;`,
		`white-space: nowrap !important;`,
	} {
		if !strings.Contains(cssText, fragment) {
			t.Fatalf("csm.css missing P6.1 fragment %q", fragment)
		}
	}
	if strings.Contains(cssText, `#csm-refresh-pill { display: none !important; }`) {
		t.Fatal("small-screen refresh status must be visually hidden, not display:none, so aria-live updates remain available")
	}
}

// TestDarkModeContrastPalette pins WEB_ROADMAP P6.4: severity badges,
// outline buttons, and muted text are recolored so WCAG AA contrast
// holds in dark mode. Pastel dark-mode backgrounds need dark text, and
// the previous muted #6b7a8d on the #1a2234 page background was
// below the threshold.
func TestDarkModeContrastPalette(t *testing.T) {
	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}

	rules := parseCSSRules(string(css))
	lightVars := cssVariables(rules[":root"])
	darkVars := cssVariables(rules[".theme-dark"])
	for name, value := range lightVars {
		if _, ok := darkVars[name]; !ok {
			darkVars[name] = value
		}
	}

	color := func(selector, property string, vars map[string]string) string {
		t.Helper()
		return resolveCSSColor(t, cssDeclaration(t, rules, selector, property), vars)
	}
	assertContrast := func(name, foreground, background string) {
		t.Helper()
		const wcagAANormalText = 4.5
		if ratio := contrastRatio(t, foreground, background); ratio < wcagAANormalText {
			t.Fatalf("%s contrast %.2f:1 for %s on %s, want at least %.1f:1", name, ratio, foreground, background, wcagAANormalText)
		}
	}

	pageDark := color(".theme-dark", "background-color", darkVars)
	cardDark := color(".theme-dark .card", "background-color", darkVars)
	topbarDark := color(".theme-dark .csm-topbar", "background", darkVars)
	for _, tc := range []struct {
		name       string
		foreground string
		background string
	}{
		{"light critical badge", color(".badge-critical", "color", lightVars), color(".badge-critical", "background", lightVars)},
		{"light high badge", color(".badge-high", "color", lightVars), color(".badge-high", "background", lightVars)},
		{"light warning badge", color(".badge-warning", "color", lightVars), color(".badge-warning", "background", lightVars)},
		{"light secondary badge", color(".badge-secondary", "color", lightVars), color(".badge-secondary", "background", lightVars)},
		{"dark critical badge", color(".theme-dark .badge-critical", "color", darkVars), color(".badge-critical", "background", darkVars)},
		{"dark high badge", color(".badge-high", "color", darkVars), color(".badge-high", "background", darkVars)},
		{"dark warning badge", color(".badge-warning", "color", darkVars), color(".badge-warning", "background", darkVars)},
		{"dark secondary badge", color(".theme-dark .badge-secondary", "color", darkVars), color(".badge-secondary", "background", darkVars)},
		{"light high outline", color(".btn-outline-high", "color", lightVars), "#ffffff"},
		{"light warning outline", color(".btn-outline-warning", "color", lightVars), "#ffffff"},
		{"dark high outline on page", color(".btn-outline-high", "color", darkVars), pageDark},
		{"dark warning outline on page", color(".btn-outline-warning", "color", darkVars), pageDark},
		{"dark high outline on card", color(".btn-outline-high", "color", darkVars), cardDark},
		{"dark warning outline on card", color(".btn-outline-warning", "color", darkVars), cardDark},
		{"light critical outline hover", color(".btn-outline-critical:hover", "color", lightVars), color(".btn-outline-critical:hover", "background", lightVars)},
		{"light high outline hover", color(".btn-outline-high:hover", "color", lightVars), color(".btn-outline-high:hover", "background", lightVars)},
		{"light warning outline hover", color(".btn-outline-warning:hover", "color", lightVars), color(".btn-outline-warning:hover", "background", lightVars)},
		{"dark critical outline hover", color(".theme-dark .btn-outline-critical:hover", "color", darkVars), color(".btn-outline-critical:hover", "background", darkVars)},
		{"dark high outline hover", color(".btn-outline-high:hover", "color", darkVars), color(".btn-outline-high:hover", "background", darkVars)},
		{"dark warning outline hover", color(".btn-outline-warning:hover", "color", darkVars), color(".btn-outline-warning:hover", "background", darkVars)},
		{"dark muted text on page", color(".theme-dark .text-muted", "color", darkVars), pageDark},
		{"dark muted text on card", color(".theme-dark .text-muted", "color", darkVars), cardDark},
		{"dark subheader on page", color(".theme-dark .subheader", "color", darkVars), pageDark},
		{"dark subheader on card", color(".theme-dark .subheader", "color", darkVars), cardDark},
		{"dark SSE pill on topbar", color(".csm-sse-pill", "color", darkVars), topbarDark},
	} {
		assertContrast(tc.name, tc.foreground, tc.background)
	}
}

func parseCSSRules(cssText string) map[string]map[string]string {
	commentPattern := regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssText = commentPattern.ReplaceAllString(cssText, "")
	rulePattern := regexp.MustCompile(`(?s)([^{}]+)\{([^{}]+)\}`)
	rules := make(map[string]map[string]string)
	for _, match := range rulePattern.FindAllStringSubmatch(cssText, -1) {
		declarations := parseCSSDeclarations(match[2])
		for _, selector := range strings.Split(match[1], ",") {
			selector = strings.Join(strings.Fields(selector), " ")
			if selector == "" || strings.HasPrefix(selector, "@") {
				continue
			}
			if _, ok := rules[selector]; !ok {
				rules[selector] = make(map[string]string)
			}
			for property, value := range declarations {
				rules[selector][property] = value
			}
		}
	}
	return rules
}

func parseCSSDeclarations(body string) map[string]string {
	declarations := make(map[string]string)
	for _, part := range strings.Split(body, ";") {
		property, value, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		declarations[strings.TrimSpace(property)] = strings.TrimSpace(value)
	}
	return declarations
}

func cssVariables(declarations map[string]string) map[string]string {
	vars := make(map[string]string)
	for property, value := range declarations {
		if strings.HasPrefix(property, "--") {
			vars[property] = value
		}
	}
	return vars
}

func cssDeclaration(t *testing.T, rules map[string]map[string]string, selector, property string) string {
	t.Helper()
	declarations, ok := rules[selector]
	if !ok {
		t.Fatalf("csm.css missing selector %s", selector)
	}
	value, ok := declarations[property]
	if !ok {
		t.Fatalf("csm.css selector %s missing property %s", selector, property)
	}
	return value
}

func resolveCSSColor(t *testing.T, value string, vars map[string]string) string {
	t.Helper()
	value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "!important"))
	if strings.HasPrefix(value, "var(") && strings.HasSuffix(value, ")") {
		name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(value, "var("), ")"))
		resolved, ok := vars[name]
		if !ok {
			t.Fatalf("csm.css variable %s is not defined", name)
		}
		return resolveCSSColor(t, resolved, vars)
	}
	return normalizeHexColor(t, value)
}

func normalizeHexColor(t *testing.T, value string) string {
	t.Helper()
	if !strings.HasPrefix(value, "#") {
		t.Fatalf("unsupported CSS color %q", value)
	}
	hex := strings.TrimPrefix(value, "#")
	switch len(hex) {
	case 3:
		hex = strings.Repeat(hex[0:1], 2) + strings.Repeat(hex[1:2], 2) + strings.Repeat(hex[2:3], 2)
	case 6:
	default:
		t.Fatalf("unsupported hex color %q", value)
	}
	return "#" + strings.ToLower(hex)
}

func contrastRatio(t *testing.T, foreground, background string) float64 {
	t.Helper()
	foregroundLum := relativeLuminance(t, foreground)
	backgroundLum := relativeLuminance(t, background)
	lighter := math.Max(foregroundLum, backgroundLum)
	darker := math.Min(foregroundLum, backgroundLum)
	return (lighter + 0.05) / (darker + 0.05)
}

func relativeLuminance(t *testing.T, hex string) float64 {
	t.Helper()
	hex = strings.TrimPrefix(normalizeHexColor(t, hex), "#")
	red := srgbChannel(t, hex[0:2])
	green := srgbChannel(t, hex[2:4])
	blue := srgbChannel(t, hex[4:6])
	return 0.2126*red + 0.7152*green + 0.0722*blue
}

func srgbChannel(t *testing.T, hex string) float64 {
	t.Helper()
	n, err := strconv.ParseUint(hex, 16, 8)
	if err != nil {
		t.Fatalf("parse CSS color channel %q: %v", hex, err)
	}
	v := float64(n) / 255
	if v <= 0.04045 {
		return v / 12.92
	}
	return math.Pow((v+0.055)/1.055, 2.4)
}

// TestPrintStylesheetWired pins the static-evidence print path: chrome and
// controls are hidden, current filtered tables print without client-side
// pagination, open detail panels stay printable, and the footer stamp is
// scoped to pages where layout.js populated the metadata attributes.
func TestPrintStylesheetWired(t *testing.T) {
	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	for _, fragment := range []string{
		"@media print {",
		".csm-sidebar,",
		".csm-topbar,",
		".csm-page-header__actions,",
		".card-actions,",
		".csm-sticky-actions,",
		".table-responsive { overflow: visible !important; }",
		".csm-detail-panel.show",
		".offcanvas-backdrop",
		"body[data-csm-print-url][data-csm-print-at]::after",
		"data-csm-print-url",
		"data-csm-print-at",
	} {
		if !strings.Contains(cssText, fragment) {
			t.Fatalf("csm.css missing print fragment %q", fragment)
		}
	}
	if strings.Contains(cssText, ".csm-bulk-bar") {
		t.Fatal("csm.css hides stale .csm-bulk-bar selector instead of the real .csm-sticky-actions bulk bar")
	}
	if strings.Contains(cssText, ".csm-detail-panel,\n") {
		t.Fatal("csm.css must keep an open detail panel printable instead of hiding every detail panel")
	}

	js, err := os.ReadFile("../../ui/static/js/layout.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`addEventListener('beforeprint', preparePrint)`,
		`addEventListener('afterprint', restorePrint)`,
		`CSM.printTables.prepare()`,
		`CSM.printTables.restore()`,
		`'data-csm-print-url'`,
		`'data-csm-print-at'`,
		`CSM.fmtDate(new Date().toISOString(), { tz: true })`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("layout.js missing print fragment %q", fragment)
		}
	}

	table, err := os.ReadFile("../../ui/static/js/table.js")
	if err != nil {
		t.Fatal(err)
	}
	tableText := string(table)
	for _, fragment := range []string{
		`CSM.printTables`,
		`prepare: function()`,
		`tbl.perPage = 0;`,
		`tbl.currentPage = 1;`,
		`snap.table.perPage = snap.perPage;`,
		`CSM._tableInstances.push(this);`,
	} {
		if !strings.Contains(tableText, fragment) {
			t.Fatalf("table.js missing print pagination fragment %q", fragment)
		}
	}
}

// TestCommandPaletteWired pins WEB_ROADMAP P5.1: a Ctrl/Cmd+K command
// palette ships in palette.js, is loaded by the layout, lists the
// shortcut in the help overlay, and ships its overlay CSS.
func TestCommandPaletteWired(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/palette.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`CSM.palette = (function()`,
		`(ev.key === 'k' || ev.key === 'K')`,
		`document.querySelectorAll('#csm-nav [data-csm-route]')`,
		`item.closest('[data-csm-admin-only][hidden]')`,
		`if (ev.defaultPrevented && !visible) return;`,
		`'Jump to page'`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("palette.js missing P5.1 fragment %q", fragment)
		}
	}

	layout := readTemplateSource(t, "../../ui/templates/layout.html")
	if !strings.Contains(layout, `<script src="/static/js/palette.js"></script>`) {
		t.Fatal("layout.html does not load palette.js")
	}

	shortcuts, err := os.ReadFile("../../ui/static/js/shortcuts.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(shortcuts), `Open command palette`) {
		t.Fatal("shortcuts.js does not advertise the command palette")
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".csm-palette {") {
		t.Fatal("csm.css missing .csm-palette rule")
	}
}

func TestCommandPaletteShortcutDoesNotFallThroughToPageShortcuts(t *testing.T) {
	shortcuts, err := os.ReadFile("../../ui/static/js/shortcuts.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(shortcuts)
	for _, fragment := range []string{
		`function _hasNonShiftModifier(e) {`,
		`return e.metaKey || e.ctrlKey || e.altKey;`,
		`if (_hasNonShiftModifier(e)) {`,
		`_cancelChord();`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("shortcuts.js missing modified-key guard fragment %q", fragment)
		}
	}

	modifierGuardIdx := strings.Index(text, `if (_hasNonShiftModifier(e)) {`)
	chordIdx := strings.Index(text, `if (_pendingChord === 'g') {`)
	findingsIdx := strings.Index(text, `if (_isFindingsPage()) {`)
	if modifierGuardIdx < 0 || chordIdx < 0 || findingsIdx < 0 {
		t.Fatal("shortcuts.js missing modifier guard, chord handler, or findings shortcut block")
	}
	if modifierGuardIdx > chordIdx || modifierGuardIdx > findingsIdx {
		t.Fatal("shortcuts.js must ignore Ctrl/Cmd/Alt-modified keys before page shortcuts can handle them")
	}
}

// TestSSEHealthPillWired pins WEB_ROADMAP P5.6: layout exposes a
// "Live updates" header pill, CSM.sse owns the EventSource lifecycle
// and broadcasts state on csm:sse-state, and layout.js subscribes and
// repaints the pill. Without this wiring operators have no signal that
// the finding stream has dropped.
func TestSSEHealthPillWired(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	tmplText := string(tmpl)
	for _, fragment := range []string{
		`id="csm-sse-pill"`,
		`class="csm-sse-pill__dot"`,
		`class="csm-sse-pill__label"`,
	} {
		if !strings.Contains(tmplText, fragment) {
			t.Fatalf("layout.html missing P5.6 fragment %q", fragment)
		}
	}

	csrf, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	csrfText := string(csrf)
	for _, fragment := range []string{
		`CSM.sse = (function()`,
		`new EventSource(resolvedUrl)`,
		`'csm:sse-state'`,
		`'/api/v1/events'`,
	} {
		if !strings.Contains(csrfText, fragment) {
			t.Fatalf("runtime missing P5.6 fragment %q", fragment)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/layout.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`document.getElementById('csm-sse-pill')`,
		`window.addEventListener('csm:sse-state'`,
		`CSM.sse.start();`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("layout.js missing P5.6 fragment %q", fragment)
		}
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".csm-sse-pill {") {
		t.Fatal("csm.css missing .csm-sse-pill rule")
	}
}

func TestSSEWrapperIgnoresStaleSources(t *testing.T) {
	src, err := readRuntimeSource()
	if err != nil {
		t.Fatal(err)
	}
	body := csmSSEBody(t, string(src))
	for _, fragment := range []string{
		`if (!started || document.hidden) return;`,
		`var resolvedUrl = (typeof CSM.apiUrl === 'function') ? CSM.apiUrl(url) : url;`,
		`var source = null;`,
		`source = new EventSource(resolvedUrl);`,
		`es = source;`,
		`source.onopen = function() {`,
		`source.onerror = function() {`,
		`source.onmessage = function(ev) {`,
	} {
		if !strings.Contains(body, fragment) {
			t.Fatalf("CSM.sse missing stale-source guard fragment %q", fragment)
		}
	}
	if got := strings.Count(body, `if (source !== es) return;`); got != 3 {
		t.Fatalf("CSM.sse should guard open/error/message handlers against stale sources, got %d guards", got)
	}
}

func csmSSEBody(t *testing.T, text string) string {
	t.Helper()
	start := strings.Index(text, "CSM.sse = (function() {")
	if start == -1 {
		t.Fatal("runtime missing CSM.sse definition")
	}
	tail := text[start:]
	end := strings.Index(tail, "\n})();\n")
	if end == -1 {
		t.Fatal("runtime CSM.sse has no terminator")
	}
	return tail[:end]
}

// TestWhatsNewBadgeWired pins WEB_ROADMAP P5.7: layout exposes a
// "What's new" header button with a notification dot, and layout.js
// shows/clears the dot based on whether the running daemon version
// differs from the acknowledged version stored in localStorage.
func TestWhatsNewBadgeWired(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	tmplText := string(tmpl)
	for _, fragment := range []string{
		`id="csm-whats-new"`,
		`class="csm-whats-new-dot position-absolute"`,
		`href="https://github.com/pidginhost/csm/releases"`,
	} {
		if !strings.Contains(tmplText, fragment) {
			t.Fatalf("layout.html missing P5.7 fragment %q", fragment)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/layout.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, fragment := range []string{
		`var btn = document.getElementById('csm-whats-new');`,
		`var STORAGE_KEY = 'csm-whatsnew-ack';`,
		`if (acknowledged !== current) {`,
		`localStorage.setItem(STORAGE_KEY, current);`,
	} {
		if !strings.Contains(jsText, fragment) {
			t.Fatalf("layout.js missing P5.7 fragment %q", fragment)
		}
	}

	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".csm-whats-new-dot {") {
		t.Fatal("csm.css missing .csm-whats-new-dot rule")
	}
}

// The /static/ handler serves unauthenticated assets (the login page needs
// them) but must not let anyone enumerate the shipped file set. noListDir
// returns a 404 for directory requests while still serving individual files.
func TestNoListDirRejectsDirectoryListing(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "js"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "js", "app.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}

	handler := http.StripPrefix("/static/", http.FileServer(noListDir{http.Dir(root)}))
	serve := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}

	// A real asset is still served.
	resp := serve("/static/js/app.js")
	if resp.Code != http.StatusOK {
		t.Fatalf("asset request = %d, want 200", resp.Code)
	}

	// Directory requests must not list contents.
	for _, dir := range []string{"/static/", "/static/js", "/static/js/"} {
		resp := serve(dir)
		if resp.Code != http.StatusNotFound {
			t.Fatalf("directory %q status = %d, want 404; body=%q", dir, resp.Code, resp.Body.String())
		}
		if strings.Contains(resp.Body.String(), "app.js") {
			t.Fatalf("directory %q leaked file listing: %q", dir, resp.Body.String())
		}
	}
}

// TestFirewallGeoIPEnrichmentChunksBatchRequests pins the fix for the
// firewall-page GeoIP 429 storm: with more than 500 blocked IPs the single
// unchunked /api/v1/geoip/batch POST got a 400 ("maximum 500 IPs per
// request"), and the per-IP fallback then fired hundreds of /api/v1/geoip
// GETs that tripped the 600 req/min API rate limit. firewall.js must chunk
// unique IPs like modsec.js does, and request failures mark the affected
// chunk's cells unavailable instead of falling back to a request per cell.
func TestFirewallGeoIPEnrichmentChunksBatchRequests(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/firewall.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	// Chunking and the failure text live in the shared helper, which
	// ui/geoip_test.js drives with 600 addresses and a failed chunk.
	if !strings.Contains(jsText, `CSM.enrichGeoIP(container, { format: formatGeo, failText: '-' });`) {
		t.Error("firewall.js does not use the chunked shared GeoIP lookup")
	}
	shared := readUIScript(t, "csm-ui.js")
	for _, fragment := range []string{
		`CSM.GEOIP_CHUNK = 250;`,
		`})(ips.slice(s, s + CSM.GEOIP_CHUNK));`,
		`.catch(function() { fail(chunk); });`,
	} {
		if !strings.Contains(shared, fragment) {
			t.Errorf("csm-ui.js missing geoip chunking fragment %q", fragment)
		}
	}
	for _, bad := range []string{
		`enrichGeoIPFallback`,
	} {
		if strings.Contains(jsText, bad) {
			t.Errorf("firewall.js still contains rate-limit-storm fragment %q", bad)
		}
	}
}

// TestNoNativeBrowserDialogsInWebUISources pins item 10: decision dialogs go
// through the themed CSM.confirm/CSM.prompt helpers, never the unstyled native
// window.confirm/window.prompt. The native dialogs ignore the dark theme, can
// be suppressed by the browser, and break the keyboard/focus handling the
// shared modal provides. toast.js keeps a bare confirm()/prompt() fallback for
// the case where the modal markup is missing; that is the helper itself, not a
// page reaching past it, so the rule is specifically about the window.* form.
func TestNoNativeBrowserDialogsInWebUISources(t *testing.T) {
	files := webUISourceFiles(t, "../../ui/static/js/*.js")
	native := regexp.MustCompile(`window\.(confirm|prompt)\s*\(`)
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if loc := native.FindIndex(src); loc != nil {
			t.Errorf("%s calls a native window.confirm/window.prompt; use CSM.confirm/CSM.prompt", path)
		}
	}
}

// TestFilePreviewsUseSharedDetailPanel pins the other half of item 10: the
// quarantine and cleanup-history file/DB previews used to hijack the
// csm-confirm-modal element (resizing it, hiding its Cancel button, swapping
// the OK label to Close) which left two competing teardown paths and risked a
// stuck modal. Previews are a detail surface, so both pages now route through
// the shared CSM.filePreview helper, which renders into the CSM.detailPanel
// offcanvas. Untrusted sample content (malware bodies, dropped DB rows) is set
// via textContent, never interpolated into innerHTML.
func TestFilePreviewsUseSharedDetailPanel(t *testing.T) {
	for _, path := range []string{
		"../../ui/static/js/quarantine.js",
		"../../ui/static/js/cleanup-history.js",
	} {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)
		if strings.Contains(text, "csm-confirm-modal") {
			t.Errorf("%s still hijacks the csm-confirm-modal element for previews; use CSM.filePreview", path)
		}
		if !strings.Contains(text, "CSM.filePreview(") {
			t.Errorf("%s should render file previews through the shared CSM.filePreview helper", path)
		}
	}

	ui, err := os.ReadFile("../../ui/static/js/csm-ui.js")
	if err != nil {
		t.Fatal(err)
	}
	uiText := string(ui)
	for _, want := range []string{
		"titleEl.textContent = opts.title || '';",
		"bodyEl.replaceChildren(opts.bodyNode);",
		"CSM.filePreview = function(title, subhead, text) {",
		"meta.textContent = subhead;",
		"pre.textContent =",
		"CSM.detailPanel.open({ title: title || 'File preview', bodyNode: body });",
	} {
		if !strings.Contains(uiText, want) {
			t.Errorf("csm-ui.js CSM.filePreview missing fragment %q", want)
		}
	}
}

// TestNoSilentFetchCatchesInWebUISources pins item 11: a fetch .catch with an
// empty body swallows the load failure, so a stuck spinner or stale panel is
// indistinguishable from genuinely-empty data and the operator never learns the
// request failed. Catches that are deliberately quiet (a CSM.confirm cancel, an
// optional best-effort poll) carry a comment explaining why, so the rule is
// specifically about the no-comment empty body.
func TestNoSilentFetchCatchesInWebUISources(t *testing.T) {
	files := webUISourceFiles(t, "../../ui/static/js/*.js")
	empty := regexp.MustCompile(`\.catch\(function\s*\([^)]*\)\s*\{\s*\}\)`)
	for _, tc := range []struct {
		name   string
		source string
		want   bool
	}{
		{"empty", `.catch(function() {})`, true},
		{"emptyWithArg", `.catch(function(err) { })`, true},
		{"commentedCancel", `.catch(function() { /* cancelled */ })`, false},
		{"commentedBestEffort", ".catch(function() {\n    // optional best-effort poll\n})", false},
		{"hasBody", `.catch(function() { return null; })`, false},
	} {
		if got := empty.MatchString(tc.source); got != tc.want {
			t.Fatalf("empty catch regex for %s = %v, want %v", tc.name, got, tc.want)
		}
	}
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if empty.Match(src) {
			t.Errorf("%s has a silent empty .catch; surface the load failure (toast or inline error)", path)
		}
	}
}

// TestConfirmCancelIsTyped pins that a cancelled CSM.confirm or CSM.prompt
// rejects with an Error, so handlers tell it apart with CSM.isCancel and
// never by the reason being empty.
func TestConfirmCancelIsTyped(t *testing.T) {
	falsy := regexp.MustCompile(`if \(!?(e|err)\) CSM\.toast`)
	for _, path := range webUISourceFiles(t, "../../ui/static/js/*.js") {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if loc := falsy.FindIndex(src); loc != nil {
			t.Errorf("%s:%d treats an empty reason as a cancel; use CSM.isCancel", path, 1+strings.Count(string(src[:loc[0]]), "\n"))
		}
	}
}

// TestLoadFailuresAreSurfaced pins the concrete item 11 fixes: a failed
// hardening report load (one-time, on page open) shows an error in place of
// the report and hides the "no audit yet" empty-state, which would read as
// if nothing had run; the firewall challenge panel (refreshed on the shared
// auto-refresh poll, so a toast would spam) renders an inline error instead
// of staying on stale placeholders, and a later good poll clears it; and the
// account page reuses the shared CSM.loading skeleton instead of a
// hand-rolled page-local skeleton.
func TestLoadFailuresAreSurfaced(t *testing.T) {
	hard, err := os.ReadFile("../../ui/static/js/hardening.js")
	if err != nil {
		t.Fatal(err)
	}
	hardText := string(hard)
	for _, want := range []string{
		`CSM.get('/api/v1/hardening', { silent: true })`,
		`document.getElementById('empty-state').classList.add('d-none');`,
		`CSM.loadError(document.getElementById('categories-container'), loadReport, { title: 'Failed to load hardening report', error: err });`,
	} {
		if !strings.Contains(hardText, want) {
			t.Errorf("hardening.js loadReport missing load-failure fragment %q", want)
		}
	}

	fw, err := os.ReadFile("../../ui/static/js/firewall.js")
	if err != nil {
		t.Fatal(err)
	}
	fwText := string(fw)
	for _, want := range []string{
		`CSM.get('/api/v1/challenge/stats', { silent: true })`,
		`document.getElementById('fw-chal-pending')`,
		`document.getElementById('fw-chal-escalated')`,
		`document.getElementById('fw-chal-recent')`,
		`CSM.clearLoadError(document.getElementById('fw-chal-body'));`,
		`CSM.loadError(document.getElementById('fw-chal-body'), loadChallenges, { title: 'Failed to load challenge activity', error: err });`,
	} {
		if !strings.Contains(fwText, want) {
			t.Errorf("firewall.js loadChallenges missing inline-error fragment %q", want)
		}
	}

	acct, err := os.ReadFile("../../ui/static/js/account.js")
	if err != nil {
		t.Fatal(err)
	}
	acctText := string(acct)
	if !strings.Contains(acctText, "CSM.loading(content)") {
		t.Error("account.js should render its loading skeleton through the shared CSM.loading helper")
	}
	if strings.Contains(acctText, `<span class="spinner-border spinner-border-sm"></span> Loading...`) {
		t.Error("account.js still hand-rolls the loading skeleton; use CSM.loading")
	}
}

// TestActionsRefreshInPlaceNotFullReload pins item 12: a fix/dismiss/suppress or
// bulk action used to call location.reload(), which throws away the operator's
// filters, search, scroll position, and place in a long triage session. The
// findings and threat pages now re-fetch and re-render in place (the firewall
// refreshFirewallData pattern), so the action paths must no longer full-reload
// and the render path must be re-entrant (old table torn down, filter option
// lists rebuilt rather than appended). The manual Refresh button legitimately
// still reloads, so the assertions target the action paths and the
// re-entrancy guards, not every reload.
func TestActionsRefreshInPlaceNotFullReload(t *testing.T) {
	findings, err := os.ReadFile("../../ui/static/js/findings.js")
	if err != nil {
		t.Fatal(err)
	}
	fText := string(findings)
	if strings.Contains(fText, "clearAndReload") {
		t.Error("findings.js still routes actions through clearAndReload (full page reload); re-render in place")
	}
	for _, want := range []string{
		"function refreshFindings()",
		"if (findingsTable) { findingsTable.destroy(); findingsTable = null; }",
		"var _findingsLoadSeq = 0;",
		"if (seq !== _findingsLoadSeq) return;",
		"if (tbody) tbody.innerHTML = '';",
		"updateSelection();",
	} {
		if !strings.Contains(fText, want) {
			t.Errorf("findings.js missing in-place refresh fragment %q", want)
		}
	}

	threat, err := os.ReadFile("../../ui/static/js/threat.js")
	if err != nil {
		t.Fatal(err)
	}
	tText := string(threat)
	for _, want := range []string{
		"function loadThreatStats()",
		"function loadTopAttackers()",
		"_attackersTable",
		"var _attackersLoadSeq = 0;",
		"var _threatStatsLoadSeq = 0;",
		"if (seq !== _attackersLoadSeq) return;",
		"if (seq !== _threatStatsLoadSeq) return;",
		"function resetAttackerSelection()",
		"_threatAttackerData = [];",
		"window._csmThreatHourlyChart.destroy();",
	} {
		if !strings.Contains(tText, want) {
			t.Errorf("threat.js missing re-entrant loader fragment %q", want)
		}
	}
	// The two bulk-action success paths were standalone 12-space-indented
	// location.reload() calls; the error-retry fallbacks are inline inside a
	// function(){...}, so this exact prefix only matched the action reloads.
	if strings.Contains(tText, "\n            location.reload();") {
		t.Error("threat.js bulk block/whitelist still full-reloads on success; call the in-place loaders")
	}
	// CSM.loadError keeps the covered DOM, so Retry reloads the failed part
	// in place instead of the whole page.
	if !strings.Contains(tText, "CSM.loadError(document.getElementById('chart-types'), loadThreatStats, {") {
		t.Error("threat.js stats load-error retry must reload the stats in place")
	}
	if !strings.Contains(tText, "CSM.loadError(document.getElementById('attackers-tbody'), loadTopAttackers, {") {
		t.Error("threat.js attackers load-error retry must reload the attackers in place")
	}
}

// TestGlobalOverflowUsesClipNotHidden pins item 13: the page used a global
// `overflow-x: hidden` to swallow horizontal overflow, but overflow-x:hidden
// forces overflow-y to compute to auto, turning html/body/.page into a scroll
// container that captures every page-level position:sticky element (the findings
// filter header, the settings panel footer, and the bulk-action bar all stopped
// sticking). overflow-x:clip contains the same horizontal overflow without
// establishing a scroll container, so sticky keeps working. Wide tables already
// scroll inside .table-responsive, so dropping the blanket rule does not let a
// table push the page wider.
func TestGlobalOverflowUsesClipNotHidden(t *testing.T) {
	css, err := os.ReadFile("../../ui/static/css/csm.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(css)
	tablerCSS, err := os.ReadFile("../../ui/static/css/tabler.min.css")
	if err != nil {
		t.Fatal(err)
	}
	rules := parseCSSRules(string(tablerCSS) + "\n" + cssText)
	scrollContainerValues := map[string]struct{}{
		"auto":    {},
		"hidden":  {},
		"overlay": {},
		"scroll":  {},
	}
	assertDoesNotCaptureSticky := func(selector string, declarations map[string]string) {
		t.Helper()
		for _, property := range []string{"overflow", "overflow-x", "overflow-y"} {
			value, ok := declarations[property]
			if !ok {
				continue
			}
			for _, token := range strings.Fields(strings.ReplaceAll(value, "!important", "")) {
				if _, captures := scrollContainerValues[token]; captures {
					t.Errorf("%s sets %s:%s, which makes it a sticky-capturing scroll container", selector, property, value)
				}
			}
		}
	}

	for _, selector := range []string{"html", "body", ".page"} {
		declarations, ok := rules[selector]
		if !ok {
			t.Fatalf("csm.css missing page overflow selector %s", selector)
		}
		if got := declarations["overflow-x"]; got != "clip" {
			t.Errorf("%s must use overflow-x: clip, got %q", selector, got)
		}
		if strings.Contains(declarations["max-width"], "100vw") {
			t.Errorf("%s must not use max-width:100vw because viewport units include the scrollbar width", selector)
		}
		assertDoesNotCaptureSticky(selector, declarations)
	}

	stickyAncestorSelectors := []string{
		".page-wrapper",
		".page-body",
		".container-xl",
		".row",
		".col-12",
		".col-md-8",
		".col-lg-9",
		".col-xxl-10",
		".card",
		"#findings-card",
		"#settings-panel",
		".settings-page",
		".settings-panel",
	}
	for _, selector := range stickyAncestorSelectors {
		if declarations, ok := rules[selector]; ok {
			assertDoesNotCaptureSticky(selector, declarations)
		}
	}

	for _, selector := range []string{
		"#findings-card > .card-header",
		".settings-panel-footer",
		".csm-sticky-actions",
	} {
		declarations, ok := rules[selector]
		if !ok {
			t.Errorf("csm.css missing sticky rule %q that the overflow-x fix protects", selector)
			continue
		}
		if got := declarations["position"]; got != "sticky" {
			t.Errorf("%s must stay sticky so the overflow-x fix protects a real sticky user, got position:%q", selector, got)
		}
	}

	screenCSS := cssText
	if idx := strings.Index(screenCSS, "@media print"); idx >= 0 {
		screenCSS = screenCSS[:idx]
	}
	if regexp.MustCompile(`(?s)\.table-responsive\s*\{[^}]*overflow\s*:\s*visible`).MatchString(screenCSS) {
		t.Error("screen .table-responsive must keep its scroll overflow; overflow:visible belongs only in the print stylesheet")
	}

	tablerRules := parseCSSRules(string(tablerCSS))
	if got := tablerRules[".table-responsive"]["overflow-x"]; got != "auto" {
		t.Errorf("Tabler .table-responsive must keep overflow-x:auto for wide tables, got %q", got)
	}
}

// TestDestructiveActionsConfirmAndOfferUndo pins item 14: every destructive
// action needs a consequence-bearing confirm, and reversible bulk actions whose
// backend hands back an undo_token wire it to the shared CSM.undo banner. The
// outbound-abuse "Block 24h" button firewalled an IP on a single click while
// every other block confirmed, and removing a ModSec escalation exclusion fired
// immediately (silently re-arming firewall escalation for that rule). The threat
// bulk block/whitelist endpoint already returns an undo_token that no caller
// consumed. Overlapping confirms share one modal, so the helper must cancel the
// older pending dialog before wiring the next one.
func TestDestructiveActionsConfirmAndOfferUndo(t *testing.T) {
	toast, err := os.ReadFile("../../ui/static/js/toast.js")
	if err != nil {
		t.Fatal(err)
	}
	toastText := string(toast)
	if strings.Count(toastText, "cancelActiveDialog();") != 2 ||
		strings.Count(toastText, "activeDialogCancel = cancelSelf;") != 2 ||
		!strings.Contains(toastText, "if (activeDialogCancel === cancelSelf) activeDialogCancel = null;") ||
		!strings.Contains(toastText, "if (settled) return;") {
		t.Error("toast.js CSM.confirm/CSM.prompt must cancel an older pending dialog before attaching new modal handlers")
	}

	email, err := os.ReadFile("../../ui/static/js/email.js")
	if err != nil {
		t.Fatal(err)
	}
	emailText := string(email)
	if !strings.Contains(emailText, "CSM.confirm('Block ' + ip + ' in the firewall for 24 hours?") {
		t.Error("email.js outbound-abuse Block 24h must confirm with consequence text before firewalling the IP")
	}
	if !strings.Contains(emailText, "if (btn.disabled) return;\n                var ip = btn.getAttribute('data-ip');") ||
		!strings.Contains(emailText, "btn.disabled = true;\n                CSM.confirm") {
		t.Error("email.js outbound-abuse Block 24h must latch the button before opening confirm to prevent duplicate submits")
	}

	// Escalation exclusions moved to the ModSec Rules page; ui/escalation_test.js
	// drives cancel, double-click and failure through the page.
	modsecRules, err := os.ReadFile("../../ui/static/js/modsec-rules.js")
	if err != nil {
		t.Fatal(err)
	}
	modsecRulesText := string(modsecRules)
	if !strings.Contains(modsecRulesText, "CSM.confirm('Stop excluding rule ' + ruleID + '?") {
		t.Error("modsec-rules.js exclusion removal must confirm before re-arming firewall escalation for the rule")
	}
	if !strings.Contains(modsecRulesText, "if (btn.disabled) return;\n            var ruleID = Number.parseInt") ||
		!strings.Contains(modsecRulesText, "_escalationBusy = true;\n            updateEscalationControls();\n            CSM.confirm") ||
		!strings.Contains(modsecRulesText, "return setEscalation(ruleID, true).catch(") ||
		!strings.Contains(modsecRulesText, "_escalationBusy = false;\n                updateEscalationControls();") ||
		!strings.Contains(modsecRulesText, "var disabled = !_escalationLoaded || _escalationLoading || _escalationBusy;") ||
		!strings.Contains(modsecRulesText, "el.disabled = disabled;") {
		t.Error("modsec-rules.js exclusion removal must latch during confirm/save and restore on cancel or failure")
	}

	threat, err := os.ReadFile("../../ui/static/js/threat.js")
	if err != nil {
		t.Fatal(err)
	}
	threatText := string(threat)
	for _, want := range []string{
		// The bulk block label names the lifetime the operator chose, so the
		// undo banner does not call a permanent block a 24h one.
		"var label = permanent ? 'Permanently blocked ' : 'Blocked ';",
		"if (data.undo_token) CSM.undo.offer({ token: data.undo_token, label: label + data.count + ' IP(s)' });",
		"if (data.undo_token) CSM.undo.offer({ token: data.undo_token, label: 'Whitelisted '",
	} {
		if !strings.Contains(threatText, want) {
			t.Errorf("threat.js bulk action must offer undo via the returned token: missing %q", want)
		}
	}
}

// The dashboard subtitle was reporting the requested page size ("5 active
// incidents") rather than the true active-incident total returned by the API
// envelope. The header must read the active filter total, and the health pill
// must reflect the server-computed security posture rather than only daemon
// liveness.
func TestDashboardHealthAndIncidentCountUseServerTruth(t *testing.T) {
	js, err := os.ReadFile("../../ui/static/js/dashboard.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)

	for _, want := range []string{
		// Bug 1: active-incident count comes from the envelope total, not the
		// length of the (capped) page slice.
		"/api/v1/incidents?status=active&limit=5",
		"typeof incData.total === 'number'",
		"_updateSubtitle(activeTotal,",
		// Bug 2: the pill tier is the server-computed posture, and the tooltip
		// surfaces the active-incident severity breakdown.
		"status.security_posture",
		"incidents_open_by_severity",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("dashboard.js missing %q", want)
		}
	}

	// The subtitle must no longer be fed the raw page-slice length.
	if strings.Contains(jsText, "_updateSubtitle(incidents.length,") {
		t.Error("dashboard.js still passes the capped page length to _updateSubtitle instead of the active-incident total")
	}
	if strings.Contains(jsText, "/api/v1/incidents?status=open&limit=5") {
		t.Error("dashboard.js still excludes contained incidents from the active incident total")
	}
}

// TestModSecPageHasFilterControls asserts the modsec workbench exposes the
// time-range, severity, and country filters and that modsec.js wires them into
// the API queries and a country column.
func TestModSecPageHasFilterControls(t *testing.T) {
	tmpl, err := os.ReadFile("../../ui/templates/modsec.html")
	if err != nil {
		t.Fatal(err)
	}
	text := string(tmpl)
	for _, want := range []string{
		`id="modsec-window-filter"`,
		`id="modsec-severity-filter"`,
		`id="modsec-country-filter"`,
		`id="events-country-filter"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("modsec.html missing filter control %q", want)
		}
	}

	js, err := os.ReadFile("../../ui/static/js/modsec.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	for _, want := range []string{
		`window=`,   // time-range param threaded into the API query
		`severity=`, // severity param threaded into the API query
		`label: 'events ' + modsecWindowShortLabel()`,
		`function resetEventsForServerFilters() {`,
		`_strip.latest = '';`,
		`function modsecEventsPaneActive() {`,
		`modsec-country-filter`,
		`events-country-filter`,
		`var countryHTML = b.country ?`,
		`if (!g.country) return '';`,
		`g.as_org`,
		`e.country`, // events table renders a country column
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("modsec.js missing filter wiring %q", want)
		}
	}
	if strings.Contains(jsText, `label: 'events 24h'`) {
		t.Error("modsec.js still hard-codes the status-strip block window")
	}
	if strings.Contains(jsText, `No ModSecurity blocks observed in the last 24 hours.`) {
		t.Error("modsec.js still hard-codes the empty-state block window")
	}
}

func TestAuthenticatedActivityHasThreatBadgesAndChartLabel(t *testing.T) {
	threat, err := os.ReadFile("../../ui/static/js/threat.js")
	if err != nil {
		t.Fatal(err)
	}
	order := regexp.MustCompile(`var order=\[([^\]]+)\]`).FindSubmatch(threat)
	if len(order) != 2 || !strings.Contains(string(order[1]), "'auth_success'") {
		t.Fatal("threat type badge list omits authenticated activity")
	}
	dashboard, err := os.ReadFile("../../ui/static/js/dashboard.js")
	if err != nil {
		t.Fatal(err)
	}
	// The label itself comes from attackdb through the page config;
	// TestAuthSuccessHasFriendlyLabel checks it.
	if !strings.Contains(string(dashboard), "var attackLabelsMap = (typeof CSM_CONFIG !== 'undefined' && CSM_CONFIG.attackTypes) || {};") {
		t.Fatal("dashboard chart does not take attack type labels from the server")
	}
}
