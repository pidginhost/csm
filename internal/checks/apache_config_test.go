package checks

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/store"
)

func writeApacheConf(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func assembledText(lines []apacheConfigLine) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, strings.TrimSpace(l.Text))
	}
	return out
}

func linesFrom(file, text string) []apacheConfigLine {
	var out []apacheConfigLine
	for _, l := range strings.Split(text, "\n") {
		out = append(out, apacheConfigLine{File: file, Text: l})
	}
	return out
}

func joined(got []string) string { return strings.Join(got, "|") }

// --- assembleApacheConfig --------------------------------------------

func TestAssembleApacheConfigSplicesIncludeAtDirectivePosition(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerTokens Full\nIncludeOptional conf-enabled/*.conf\nTraceEnable On\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "harden.conf"), "ServerTokens Prod\n")

	got := assembledText(assembleApacheConfig(main))
	want := "ServerTokens Full|ServerTokens Prod|TraceEnable On"
	if joined(got) != want {
		t.Errorf("assembled order = %q, want %q", joined(got), want)
	}
}

func TestAssembleApacheConfigAttributesLinesToSourceFile(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	snippet := filepath.Join(root, "conf-enabled", "harden.conf")
	writeApacheConf(t, main, "IncludeOptional conf-enabled/*.conf\n")
	writeApacheConf(t, snippet, "FileETag None\n")

	for _, l := range assembleApacheConfig(main) {
		if strings.Contains(l.Text, "FileETag") {
			if l.File != snippet {
				t.Errorf("FileETag attributed to %q, want %q", l.File, snippet)
			}
			return
		}
	}
	t.Fatal("FileETag line missing from assembled config")
}

func TestAssembleApacheConfigResolvesIncludesAgainstServerRoot(t *testing.T) {
	root := t.TempDir()
	serverRoot := filepath.Join(root, "srv")
	main := filepath.Join(root, "httpd.conf")
	writeApacheConf(t, main, "ServerRoot \""+serverRoot+"\"\nInclude conf.d/*.conf\n")
	writeApacheConf(t, filepath.Join(serverRoot, "conf.d", "extra.conf"), "FileETag None\n")

	got := joined(assembledText(assembleApacheConfig(main)))
	if !strings.Contains(got, "FileETag None") {
		t.Errorf("include not resolved against ServerRoot: %q", got)
	}
}

func TestAssembleApacheConfigAppliesServerRootInDirectiveOrder(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	secondRoot := filepath.Join(root, "second")
	writeApacheConf(t, main, "Include before/*.conf\nServerRoot \""+secondRoot+"\"\nInclude after/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "before", "first.conf"), "ServerTokens Full\n")
	writeApacheConf(t, filepath.Join(secondRoot, "after", "second.conf"), "ServerTokens Prod\n")

	got := joined(assembledText(assembleApacheConfig(main)))
	want := "ServerTokens Full|ServerRoot \"" + secondRoot + "\"|ServerTokens Prod"
	if got != want {
		t.Errorf("assembled order = %q, want %q", got, want)
	}
}

func TestAssembleApacheConfigReadsQuotedIncludePath(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "IncludeOptional \"conf enabled/*.conf\"\n")
	writeApacheConf(t, filepath.Join(root, "conf enabled", "hardening.conf"), "TraceEnable Off\n")

	if got := joined(assembledText(assembleApacheConfig(main))); got != "TraceEnable Off" {
		t.Errorf("quoted include output = %q, want TraceEnable Off", got)
	}
}

func TestAssembleApacheConfigFollowsContinuedIncludeDirective(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "IncludeOptional \\\n  conf-enabled/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "hardening.conf"), "TraceEnable Off\n")

	if got := joined(assembledText(assembleApacheConfig(main))); got != "TraceEnable Off" {
		t.Errorf("continued include output = %q, want TraceEnable Off", got)
	}
}

func TestAssembleApacheConfigDefaultsServerRootToConfigDir(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "IncludeOptional conf-enabled/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "harden.conf"), "TraceEnable Off\n")

	got := joined(assembledText(assembleApacheConfig(main)))
	if !strings.Contains(got, "TraceEnable Off") {
		t.Errorf("include not resolved against config dir: %q", got)
	}
}

func TestAssembleApacheConfigDefaultsServerRootAboveConfDirectory(t *testing.T) {
	root := t.TempDir()
	serverRoot := filepath.Join(root, "etc", "apache2")
	main := filepath.Join(serverRoot, "conf", "httpd.conf")
	writeApacheConf(t, main, "IncludeOptional conf.d/*.conf\n")
	writeApacheConf(t, filepath.Join(serverRoot, "conf.d", "hardening.conf"), "FileETag None\n")

	if got := joined(assembledText(assembleApacheConfig(main))); got != "FileETag None" {
		t.Errorf("EA4 fallback output = %q, want FileETag None", got)
	}
}

func TestAssembleApacheConfigIncludesEveryGlobMatchInSortedOrder(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "IncludeOptional conf-enabled/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "z-last.conf"), "ServerTokens Full\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "a-first.conf"), "ServerTokens Prod\n")

	want := "ServerTokens Prod|ServerTokens Full"
	if got := joined(assembledText(assembleApacheConfig(main))); got != want {
		t.Errorf("glob order = %q, want %q", got, want)
	}
}

func TestAssembleApacheConfigReadsDirectoryInclude(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "Include conf.d\n")
	writeApacheConf(t, filepath.Join(root, "conf.d", "extra.conf"), "ServerSignature Off\n")

	got := joined(assembledText(assembleApacheConfig(main)))
	if !strings.Contains(got, "ServerSignature Off") {
		t.Errorf("directory include not expanded: %q", got)
	}
}

func TestAssembleApacheConfigBreaksIncludeCycle(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "a.conf")
	b := filepath.Join(root, "b.conf")
	writeApacheConf(t, a, "MarkerA\nInclude b.conf\n")
	writeApacheConf(t, b, "MarkerB\nInclude a.conf\n")

	got := joined(assembledText(assembleApacheConfig(a)))
	if strings.Count(got, "MarkerA") != 1 || strings.Count(got, "MarkerB") != 1 {
		t.Errorf("cycle not broken cleanly: %q", got)
	}
	if _, complete := assembleApacheConfigWithStatus(a); complete {
		t.Error("recursive include reported as a complete traversal")
	}
}

func TestAssembleApacheConfigPreservesRepeatedIncludes(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	snippet := filepath.Join(root, "shared.conf")
	writeApacheConf(t, main, "Include shared.conf\nServerTokens Full\nInclude shared.conf\n")
	writeApacheConf(t, snippet, "ServerTokens Prod\n")

	got := joined(assembledText(assembleApacheConfig(main)))
	if got != "ServerTokens Prod|ServerTokens Full|ServerTokens Prod" {
		t.Errorf("repeated include output = %q", got)
	}
}

func TestAssembleApacheConfigIgnoresCommentedInclude(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "#IncludeOptional conf-enabled/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "harden.conf"), "ServerTokens Prod\n")

	if got := joined(assembledText(assembleApacheConfig(main))); strings.Contains(got, "ServerTokens Prod") {
		t.Errorf("commented include was followed: %q", got)
	}
}

func TestAssembleApacheConfigToleratesMissingInclude(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "Include missing/*.conf\nServerTokens Prod\n")

	want := "ServerTokens Prod"
	if got := joined(assembledText(assembleApacheConfig(main))); got != want {
		t.Errorf("missing include changed output: %q, want %q", got, want)
	}
	if _, complete := assembleApacheConfigWithStatus(main); complete {
		t.Error("missing required Include reported as complete")
	}
}

func TestAssembleApacheConfigAllowsMissingOptionalInclude(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "IncludeOptional missing/*.conf\nServerTokens Prod\n")

	if _, complete := assembleApacheConfigWithStatus(main); !complete {
		t.Error("missing IncludeOptional reported as incomplete")
	}
}

func TestAssembleApacheConfigDoesNotIgnoreOptionalIncludeReadError(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	child := filepath.Join(root, "private.conf")
	withMockOS(t, &mockOS{
		stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		readFile: func(name string) ([]byte, error) {
			switch name {
			case main:
				return []byte("IncludeOptional private.conf\nServerTokens Prod\n"), nil
			case child:
				return nil, os.ErrPermission
			default:
				return nil, os.ErrNotExist
			}
		},
	})

	if _, complete := assembleApacheConfigWithStatus(main); complete {
		t.Error("unreadable IncludeOptional target reported a complete traversal")
	}
}

// --- apacheIndexesScopes ---------------------------------------------

func TestApacheIndexesScopesReportsDirectoryScope(t *testing.T) {
	got := apacheIndexesScopes(linesFrom("apache2.conf", "<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n</Directory>\n"))
	if len(got) != 1 || got[0] != "Directory /var/www/" {
		t.Errorf("scopes = %v, want [Directory /var/www/]", got)
	}
}

func TestApacheIndexesScopesIgnoresDisabledDirectory(t *testing.T) {
	got := apacheIndexesScopes(linesFrom("apache2.conf", "<Directory /var/www/>\n\tOptions -Indexes +FollowSymLinks\n</Directory>\n"))
	if len(got) != 0 {
		t.Errorf("scopes = %v, want none", got)
	}
}

func TestApacheIndexesScopesLastDirectiveInScopeWins(t *testing.T) {
	got := apacheIndexesScopes(linesFrom("apache2.conf", "<Directory /srv/>\n\tOptions Indexes\n\tOptions -Indexes\n</Directory>\n"))
	if len(got) != 0 {
		t.Errorf("scopes = %v, want none (last directive disables)", got)
	}
}

func TestApacheIndexesScopesTreatsOptionsAllAsIndexing(t *testing.T) {
	got := apacheIndexesScopes(linesFrom("apache2.conf", "Options All\n"))
	if len(got) != 1 || got[0] != "server config" {
		t.Errorf("scopes = %v, want [server config]", got)
	}
}

func TestApacheIndexesScopesTreatsConditionalBlockAsServerScope(t *testing.T) {
	got := apacheIndexesScopes(linesFrom("apache2.conf", "<IfModule mod_autoindex.c>\n\tOptions Indexes\n</IfModule>\n"))
	if len(got) != 1 || got[0] != "server config" {
		t.Errorf("scopes = %v, want [server config]", got)
	}
}

func TestApacheIndexesScopesConditionalDisableDoesNotHideGlobalGrant(t *testing.T) {
	got := apacheIndexesScopes(linesFrom("apache2.conf", "Options Indexes\n<IfDefine HARDENED>\nOptions -Indexes\n</IfDefine>\n"))
	if len(got) != 1 || got[0] != "server config" {
		t.Errorf("scopes = %v, want [server config]", got)
	}
}

func TestApacheIndexesScopesServerScopeDoesNotClearDirectoryScope(t *testing.T) {
	// The reported case: a hardening snippet sets server-scope Options
	// -Indexes, but <Directory /var/www/> still grants Indexes and wins
	// for that tree.
	got := apacheIndexesScopes(linesFrom("apache2.conf", "<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n</Directory>\nOptions -Indexes\n"))
	if len(got) != 1 || got[0] != "Directory /var/www/" {
		t.Errorf("scopes = %v, want [Directory /var/www/]", got)
	}
}

func TestApacheIndexesScopesDoesNotInventInheritedChildGrant(t *testing.T) {
	got := apacheIndexesScopes(linesFrom("apache2.conf", "Options -Indexes\n<Directory /var/www/>\n\tOptions +FollowSymLinks\n</Directory>\n"))
	if len(got) != 0 {
		t.Errorf("scopes = %v, want none when the child only merges a non-Indexes option", got)
	}
}

func TestApacheIndexesScopesIgnoresCommentedOptions(t *testing.T) {
	got := apacheIndexesScopes(linesFrom("apache2.conf", "# Options Indexes\n"))
	if len(got) != 0 {
		t.Errorf("scopes = %v, want none", got)
	}
}

// --- auditApacheDirectives -------------------------------------------

func auditByName(results []store.AuditResult, name string) (store.AuditResult, bool) {
	for _, r := range results {
		if r.Name == name {
			return r, true
		}
	}
	return store.AuditResult{}, false
}

func TestAuditApacheDirectivesHonorsIncludedSnippet(t *testing.T) {
	// Reported case: hardening directives live in conf-enabled/ so the
	// distro's apache2.conf stays untouched.
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerName localhost\nIncludeOptional conf-enabled/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "harden.conf"),
		"ServerTokens Prod\nServerSignature Off\nTraceEnable Off\nFileETag None\n")

	results := auditApacheDirectives(main)
	for _, name := range []string{"web_server_tokens", "web_server_signature", "web_trace_enable", "web_file_etag"} {
		r, ok := auditByName(results, name)
		if !ok {
			t.Fatalf("%s missing from results", name)
		}
		if r.Status != "pass" {
			t.Errorf("%s = %s (%s), want pass", name, r.Status, r.Message)
		}
	}
}

func TestAuditApacheDirectivesNamesSnippetThatSetTheValue(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	snippet := filepath.Join(root, "conf-enabled", "harden.conf")
	writeApacheConf(t, main, "IncludeOptional conf-enabled/*.conf\n")
	writeApacheConf(t, snippet, "ServerTokens Full\n")

	r, ok := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if !ok {
		t.Fatal("web_server_tokens missing")
	}
	if !strings.Contains(r.Fix, snippet) {
		t.Errorf("fix = %q, want it to name %q", r.Fix, snippet)
	}
}

func TestAuditApacheDirectivesLastServerScopeValueWins(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerTokens Full\nIncludeOptional conf-enabled/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "harden.conf"), "ServerTokens Prod\n")

	r, _ := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if r.Status != "pass" {
		t.Errorf("web_server_tokens = %s (%s), want pass", r.Status, r.Message)
	}
}

func TestAuditApacheDirectivesMainDirectiveAfterIncludeWins(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "IncludeOptional conf-enabled/*.conf\nServerTokens Full\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "hardening.conf"), "ServerTokens Prod\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if result.Status != "fail" {
		t.Errorf("web_server_tokens = %s (%s), want later main-file directive to win", result.Status, result.Message)
	}
}

func TestAuditApacheDirectivesConditionalGoodValueDoesNotHideBadDefault(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerTokens Full\n<IfDefine HARDENED>\nServerTokens Prod\n</IfDefine>\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if result.Status != "fail" {
		t.Errorf("web_server_tokens = %s (%s), want fail", result.Status, result.Message)
	}
}

func TestAuditApacheDirectivesWarnsOnConditionalBadValue(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerTokens Prod\n<IfDefine VERBOSE>\nServerTokens Full\n</IfDefine>\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if result.Status != "warn" {
		t.Errorf("web_server_tokens = %s (%s), want warn", result.Status, result.Message)
	}
}

func TestAuditApacheDirectivesKeepsSeparateElseBranches(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerTokens Prod\n<IfDefine A>\nServerTokens Prod\n</IfDefine>\n<Else>\nServerTokens Full\n</Else>\n<IfDefine B>\nServerTokens Prod\n</IfDefine>\n<Else>\nServerTokens Prod\n</Else>\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if result.Status == "pass" {
		t.Errorf("insecure first Else branch was overwritten by a later Else: %s", result.Message)
	}
}

func TestAuditApacheDirectivesLaterGlobalValueOverridesConditional(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "<IfDefine VERBOSE>\nServerTokens Full\n</IfDefine>\nServerTokens Prod\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if result.Status != "pass" {
		t.Errorf("web_server_tokens = %s (%s), want pass from later unconditional value", result.Status, result.Message)
	}
}

func TestAuditApacheDirectivesRuntimeIfAppliesAfterGlobalDirectives(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "<If \"true\">\nServerSignature On\n</If>\nServerSignature Off\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_signature")
	if result.Status == "pass" {
		t.Errorf("runtime If override was cleared by a later global directive: %s", result.Message)
	}
}

func TestAuditApacheDirectivesDoesNotGuessConditionalServerRoot(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	alternateRoot := filepath.Join(root, "alternate")
	writeApacheConf(t, main, "<IfDefine ALT>\nServerRoot \""+alternateRoot+"\"\n</IfDefine>\nIncludeOptional conf.d/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "conf.d", "tokens.conf"), "ServerTokens Full\n")
	writeApacheConf(t, filepath.Join(alternateRoot, "conf.d", "tokens.conf"), "ServerTokens Prod\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if result.Status == "pass" {
		t.Errorf("conditional ServerRoot was assumed active: %s", result.Message)
	}
}

func TestAuditApacheDirectivesReportsVirtualHostScopedValue(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerSignature Off\n<VirtualHost *:80>\n\tServerSignature On\n</VirtualHost>\n")

	r, _ := auditByName(auditApacheDirectives(main), "web_server_signature")
	if r.Status != "fail" {
		t.Errorf("web_server_signature = %s (%s), want fail for vhost override", r.Status, r.Message)
	}
}

func TestAuditApacheDirectivesKeepsSameAddressVirtualHostsSeparate(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerSignature Off\n<VirtualHost *:80>\nServerSignature On\n</VirtualHost>\n<VirtualHost *:80>\nServerSignature Off\n</VirtualHost>\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_signature")
	if result.Status != "fail" {
		t.Errorf("web_server_signature = %s (%s), want fail for the first vhost", result.Status, result.Message)
	}
}

func TestAuditApacheDirectivesDoesNotPopMismatchedContainer(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerTokens Full\n<Directory /srv>\n</VirtualHost>\nServerTokens Prod\n")

	result, _ := auditByName(auditApacheDirectives(main), "web_server_tokens")
	if result.Status != "fail" {
		t.Errorf("web_server_tokens = %s (%s), want fail for unsafe server scope", result.Status, result.Message)
	}
}

func TestAuditApacheDirectivesDoesNotPassIncompleteTraversal(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "ServerTokens Prod\nServerSignature Off\nTraceEnable Off\nFileETag None\nInclude missing.conf\nOptions -Indexes\n")

	for _, result := range auditApacheDirectives(main) {
		if result.Status == "pass" {
			t.Errorf("%s passed after required include was not read", result.Name)
		}
	}
}

func TestAuditApacheDirectivesReportsDirectoryScopedIndexing(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n</Directory>\nIncludeOptional conf-enabled/*.conf\n")
	writeApacheConf(t, filepath.Join(root, "conf-enabled", "harden.conf"), "Options -Indexes\n")

	r, ok := auditByName(auditApacheDirectives(main), "web_directory_listing")
	if !ok {
		t.Fatal("web_directory_listing missing")
	}
	if r.Status != "warn" {
		t.Fatalf("web_directory_listing = %s (%s), want warn", r.Status, r.Message)
	}
	if !strings.Contains(r.Message, "Directory /var/www/") {
		t.Errorf("message = %q, want it to name the scope", r.Message)
	}
}

func TestAuditApacheDirectivesPassesWhenNoScopeGrantsIndexing(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	writeApacheConf(t, main, "<Directory /var/www/>\n\tOptions -Indexes +FollowSymLinks\n</Directory>\n")

	r, _ := auditByName(auditApacheDirectives(main), "web_directory_listing")
	if r.Status != "pass" {
		t.Errorf("web_directory_listing = %s (%s), want pass", r.Status, r.Message)
	}
}

// The hardening audit trusts a directive only when the whole tree was read:
// an optional include directory it cannot list must warn, not pass.
func TestApacheAuditUnreadableOptionalInclude(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "httpd.conf")
	writeApacheConf(t, main, "ServerTokens Prod\nIncludeOptional conf.d/*.conf\n")
	writeApacheConf(t, filepath.Join(dir, "conf.d", "site.conf"), "ServerSignature Off\n")
	status := func() string {
		for _, r := range auditApacheDirectives(main) {
			if r.Name == "web_server_tokens" {
				return r.Status
			}
		}
		return ""
	}
	if got := status(); got != "pass" {
		t.Fatalf("readable tree: web_server_tokens = %q, want pass", got)
	}
	withDeniedPaths(t, filepath.Join(dir, "conf.d"))
	if got := status(); got != "warn" {
		t.Fatalf("unreadable include directory: web_server_tokens = %q, want warn", got)
	}
}

func TestApacheAuditReadsLiteralIncludeNames(t *testing.T) {
	for _, name := range []string{"conf#edge/extra.conf", "conf'edge'/extra.conf", `conf\edge/extra.conf`} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeApacheConf(t, filepath.Join(dir, name), "ServerTokens Full\n")
			main := filepath.Join(dir, "httpd.conf")
			writeApacheConf(t, main, "ServerTokens Prod\nIncludeOptional "+name+"\n")
			got, ok := auditByName(auditApacheDirectives(main), "web_server_tokens")
			if !ok || got.Status != "fail" {
				t.Fatalf("web_server_tokens = %+v, want fail from the included setting", got)
			}
		})
	}
}

// --- source locations ------------------------------------------------

type apacheLoc struct {
	File, Text string
	Line       int
	Root       string
}

func apacheLocs(lines []apacheConfigLine) []apacheLoc {
	out := make([]apacheLoc, 0, len(lines))
	for _, l := range lines {
		out = append(out, apacheLoc{File: l.File, Text: l.Text, Line: l.Line, Root: l.ServerRoot})
	}
	return out
}

func requireApacheLocs(t *testing.T, got []apacheConfigLine, want []apacheLoc) {
	t.Helper()
	if g := apacheLocs(got); !reflect.DeepEqual(g, want) {
		t.Fatalf("lines =\n%+v\nwant\n%+v", g, want)
	}
}

func TestAssembleApacheConfigLineNumbers(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	one := filepath.Join(root, "sites", "one.conf")
	two := filepath.Join(root, "two.conf")
	writeApacheConf(t, main, "# comment\n\nServerName example.test\n<VirtualHost *:80>\n"+
		"DocumentRoot /srv/a \\\n  extra\nInclude sites/one.conf\n</VirtualHost>\n"+
		"Alias /x \\\r\n /srv/x\r\nFoo \"unterminated\nTraceEnable Off")
	// Includes resolve against ServerRoot, not the including file.
	writeApacheConf(t, one, "Header one\nInclude two.conf\nAfter one\n")
	writeApacheConf(t, two, "\nNested two\n")

	got := assembleApacheConfigDetailed(main)
	lines, issues := got.Lines, got.Issues
	requireApacheLocs(t, lines, []apacheLoc{
		{main, "# comment", 1, root},
		{main, "", 2, root},
		{main, "ServerName example.test", 3, root},
		{main, "<VirtualHost *:80>", 4, root},
		{main, "DocumentRoot /srv/a   extra", 5, root},
		{one, "Header one", 1, root},
		{two, "", 1, root},
		{two, "Nested two", 2, root},
		{one, "After one", 3, root},
		{main, "</VirtualHost>", 8, root},
		{main, "Alias /x  /srv/x", 9, root},
		{main, `Foo "unterminated`, 11, root},
		{main, "TraceEnable Off", 12, root},
	})
	if want := []webConfigIssue{{File: main, Line: 11, Reason: "malformed directive"}}; !reflect.DeepEqual(issues, want) {
		t.Fatalf("issues = %+v, want %+v", issues, want)
	}
}

// ServerRoot changes apply in directive order, carry across include
// boundaries and leave the base unknown after a relative or invalid value
// until an absolute value replaces it.
func TestAssembleApacheConfigTracksServerRoot(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "conf", "httpd.conf")
	alt := filepath.Join(root, "alt")
	inc := filepath.Join(alt, "inc.conf")
	abs := filepath.Join(root, "abs.conf")
	final := filepath.Join(root, "final")
	writeApacheConf(t, main, strings.Join([]string{
		"A",
		"ServerRoot " + alt,
		"B",
		"Include inc.conf",
		"D",
		"ServerRoot rel",
		"E",
		`ServerRoot "a b" c`,
		"F",
		"Include late.conf",
		"Include " + abs,
		"ServerRoot " + final,
		"G",
	}, "\n"))
	writeApacheConf(t, inc, "C\nServerRoot "+filepath.Join(alt, "sub")+"\n")
	writeApacheConf(t, abs, "H\n")
	// Neither the snippet directory nor a guessed base may anchor late.conf.
	for _, dir := range []string{filepath.Join(root, "conf"), alt, filepath.Join(alt, "sub"), filepath.Join(alt, "sub", "rel"), root} {
		writeApacheConf(t, filepath.Join(dir, "late.conf"), "Late\n")
	}

	got := assembleApacheConfigDetailed(main)
	lines, issues := got.Lines, got.Issues
	sub := filepath.Join(alt, "sub")
	requireApacheLocs(t, lines, []apacheLoc{
		{main, "A", 1, root},
		{main, "ServerRoot " + alt, 2, root},
		{main, "B", 3, alt},
		{inc, "C", 1, alt},
		{inc, "ServerRoot " + sub, 2, alt},
		{main, "D", 5, sub},
		{main, "ServerRoot rel", 6, sub},
		{main, "E", 7, ""},
		{main, `ServerRoot "a b" c`, 8, ""},
		{main, "F", 9, ""},
		{abs, "H", 1, ""},
		{main, "ServerRoot " + final, 12, ""},
		{main, "G", 13, final},
	})
	want := []webConfigIssue{
		{File: main, Line: 6, Target: "rel", Reason: "relative ServerRoot"},
		{File: main, Line: 8, Target: "a b c", Reason: "invalid ServerRoot"},
		{File: main, Line: 10, Target: "late.conf", Reason: "include base unknown"},
	}
	if !reflect.DeepEqual(issues, want) {
		t.Fatalf("issues = %+v\nwant %+v", issues, want)
	}
	if got.ServerRoot != final {
		t.Fatalf("final ServerRoot = %q, want %q", got.ServerRoot, final)
	}
	if _, complete := assembleApacheConfigWithStatus(main); complete {
		t.Fatal("tree with invalid ServerRoot reported complete")
	}
}

// A ServerRoot inside a section holds for the rest of that section only;
// after it the base is unknown until an unconditional value returns.
func TestAssembleApacheConfigConditionalServerRoot(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	cond := filepath.Join(root, "cond")
	inner := filepath.Join(root, "inner")
	back := filepath.Join(root, "back")
	writeApacheConf(t, filepath.Join(root, "rel.conf"), "Rel\n")
	writeApacheConf(t, filepath.Join(cond, "rel.conf"), "Rel\n")
	writeApacheConf(t, main, strings.Join([]string{
		"<IfModule mod_x.c>",
		"ServerRoot " + cond,
		"Inside",
		"</IfModule>",
		"After",
		"Include rel.conf",
		"ServerRoot " + back,
		"<IfModule a>",
		"<IfModule b>",
		"ServerRoot " + inner,
		"</IfModule>",
		"Outer",
		"</IfModule>",
	}, "\n"))

	got := assembleApacheConfigDetailed(main)
	lines, issues := got.Lines, got.Issues
	requireApacheLocs(t, lines, []apacheLoc{
		{main, "<IfModule mod_x.c>", 1, root},
		{main, "ServerRoot " + cond, 2, root},
		{main, "Inside", 3, cond},
		{main, "</IfModule>", 4, cond},
		{main, "After", 5, ""},
		{main, "ServerRoot " + back, 7, ""},
		{main, "<IfModule a>", 8, back},
		{main, "<IfModule b>", 9, back},
		{main, "ServerRoot " + inner, 10, back},
		{main, "</IfModule>", 11, inner},
		{main, "Outer", 12, ""},
		{main, "</IfModule>", 13, ""},
	})
	want := []webConfigIssue{
		{File: main, Line: 2, Target: cond, Reason: "ServerRoot in a section"},
		{File: main, Line: 6, Target: "rel.conf", Reason: "include base unknown"},
		{File: main, Line: 10, Target: inner, Reason: "ServerRoot in a section"},
	}
	if !reflect.DeepEqual(issues, want) {
		t.Fatalf("issues = %+v\nwant %+v", issues, want)
	}
	if got.ServerRoot != "" {
		t.Fatalf("final ServerRoot = %q after a conditional value", got.ServerRoot)
	}
}

func TestAssembleApacheConfigDetailedIssues(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	cycle := filepath.Join(root, "cycle.conf")
	locked := filepath.Join(root, "opt", "a.conf")
	writeApacheConf(t, locked, "Locked\n")
	writeApacheConf(t, cycle, "Include "+cycle+"\n")
	if err := os.MkdirAll(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeApacheConf(t, main, strings.Join([]string{
		"IncludeOptional missing.conf",
		"IncludeOptional opt/*.conf",
		// Once a read fails only absolute targets are independent.
		"Include " + filepath.Join(root, "required.conf"),
		"Include " + filepath.Join(root, "empty/*.conf"),
		"Include " + cycle,
		`Bad "quote`,
		"<Directory /srv>",
		"</VirtualHost>",
		"</Directory>",
		"Include a b",
		"Include ${X}/a.conf",
		"IncludeOptional " + filepath.Join(root, "empty/*.conf"),
		"<Location /x>",
	}, "\n"))
	withDeniedPaths(t, locked)

	issues := assembleApacheConfigDetailed(main).Issues
	if len(issues) != 9 ||
		issues[0].File != main || issues[0].Line != 2 || issues[0].Target != locked || !strings.HasPrefix(issues[0].Reason, "unreadable: ") ||
		issues[1].File != main || issues[1].Line != 3 || issues[1].Target != filepath.Join(root, "required.conf") || !strings.HasPrefix(issues[1].Reason, "unreadable: ") {
		t.Fatalf("issues = %+v", issues)
	}
	want := []webConfigIssue{
		{File: main, Line: 4, Target: filepath.Join(root, "empty/*.conf"), Reason: "no include match"},
		{File: cycle, Line: 1, Target: cycle, Reason: "include cycle"},
		{File: main, Line: 6, Reason: "malformed directive"},
		{File: main, Line: 8, Reason: "mismatched container"},
		{File: main, Line: 10, Target: "a b", Reason: "malformed include"},
		{File: main, Line: 11, Target: "${X}/a.conf", Reason: "variable-dependent include"},
		{File: main, Line: 13, Reason: "unclosed container"},
	}
	if got := issues[2:]; !reflect.DeepEqual(got, want) {
		t.Fatalf("issues = %+v\nwant %+v", got, want)
	}
}

// Every VirtualHost occurrence is its own scope, including an empty one and
// each expansion of a file included twice.
func TestApacheVHostScopes(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "apache2.conf")
	vhost := filepath.Join(root, "vhost.conf")
	writeApacheConf(t, vhost, "\n<VirtualHost *:80>\nDocumentRoot /srv/v\n</VirtualHost>\n")
	writeApacheConf(t, main, strings.Join([]string{
		"DocumentRoot /srv/main",
		"Include vhost.conf",
		"<VirtualHost *:80>",
		"</VirtualHost>",
		"Include vhost.conf",
		"<IfModule ssl_module>",
		"<VirtualHost *:443>",
		"DocumentRoot /srv/ssl",
		"</VirtualHost>",
		"</IfModule>",
		"Tail",
	}, "\n"))

	got := assembleApacheConfigDetailed(main)
	lines, issues := got.Lines, got.Issues
	if len(issues) != 0 {
		t.Fatalf("issues = %+v", issues)
	}
	want := []apacheVHostScope{{ID: 1, File: vhost, Line: 2}, {ID: 2, File: main, Line: 3}, {ID: 3, File: vhost, Line: 2}, {ID: 4, File: main, Line: 7}}
	scopes := apacheVHostScopes(lines)
	// Only the last virtual host opens inside a conditional section.
	if len(scopes) == 4 {
		if scopes[3].Condition == "" {
			t.Fatalf("scope %+v opens inside IfModule, want its condition", scopes[3])
		}
		scopes[3].Condition = ""
	}
	if !reflect.DeepEqual(scopes, want) {
		t.Fatalf("scopes = %+v, want %+v", scopes, want)
	}
	var walked []string
	valid := walkApacheLines(lines, func(line apacheConfigLine, fields []string, ctx apacheLineContext) {
		walked = append(walked, fields[len(fields)-1]+"@"+strconv.Itoa(ctx.VHostID))
	})
	if w := "/srv/main@0|/srv/v@1|/srv/v@3|/srv/ssl@4|Tail@0"; !valid || joined(walked) != w {
		t.Fatalf("walk = %q (valid %v), want %q", joined(walked), valid, w)
	}
}

// httpd applies ServerRoot while reading but DocumentRoot only afterwards,
// so a relative DocumentRoot resolves against the root reading ends with.
// A directive or section that could be ServerRoot leaves that root unknown.
func TestApacheAssemblyFinalServerRoot(t *testing.T) {
	root := t.TempDir()
	alt := filepath.Join(root, "alt")
	other := filepath.Join(root, "other")
	for _, tc := range []struct {
		name, main, inc string
		// lastRoot is the read-time root of the last line; "default" is
		// the main file's directory.
		final, lastRoot string
	}{
		{"set after DocumentRoot", "DocumentRoot htdocs\nServerRoot " + alt, "", alt, "default"},
		{"set in included file", "Include inc.conf\nDocumentRoot htdocs", "ServerRoot " + alt + "\n", alt, alt},
		{"conditional", "<IfModule x>\nServerRoot " + alt + "\n</IfModule>\nDocumentRoot htdocs", "", "", ""},
		{"conditional then unconditional", "<IfModule x>\nServerRoot " + alt + "\n</IfModule>\nServerRoot " + other + "\nDocumentRoot htdocs", "", other, other},
		{"unclosed conditional", "<IfModule x>\nServerRoot " + alt + "\nDocumentRoot htdocs", "", "", alt},
		{"invalid", "ServerRoot a b\nDocumentRoot htdocs", "", "", ""},
		{"variable directive", "${X} " + alt + "\nDocumentRoot htdocs", "", "", ""},
		{"variable directive then ServerRoot", "${X} " + alt + "\nServerRoot " + other + "\nDocumentRoot htdocs", "", other, other},
		{"malformed section", "<IfModule x\nServerRoot " + alt + "\n</IfModule>\nDocumentRoot htdocs", "", "", ""},
		{"malformed section then ServerRoot", "<IfModule x\nServerRoot " + alt + "\n</IfModule>\nServerRoot " + other + "\nDocumentRoot htdocs", "", "", ""},
		{"variable section", "<${X} y>\nServerRoot " + alt + "\n</${X}>\nDocumentRoot htdocs", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "apache2.conf")
			writeApacheConf(t, main, tc.main)
			if tc.inc != "" {
				writeApacheConf(t, filepath.Join(dir, "inc.conf"), tc.inc)
			}
			lastRoot := tc.lastRoot
			if lastRoot == "default" {
				lastRoot = dir
			}
			got := assembleApacheConfigDetailed(main)
			last := got.Lines[len(got.Lines)-1]
			if got.ServerRoot != tc.final || last.ServerRoot != lastRoot {
				t.Fatalf("final ServerRoot = %q, last line root = %q; want %q, %q", got.ServerRoot, last.ServerRoot, tc.final, lastRoot)
			}
		})
	}
}

func TestApacheAssemblyUnknownBase(t *testing.T) {
	for _, tc := range []struct{ name, directive string }{
		{"relative root", "ServerRoot rel"},
		{"unterminated root", `sErVeRrOoT "/srv/new`},
		{"unterminated variable directive", `${SETTING} "/srv/new`},
		{"malformed include", `Include "base.conf`},
		{"unresolved include", "IncludeOptional ${CONFIG}/base.conf"},
		{"missing required file", "Include missing.conf"},
		{"cycle", "Include apache2.conf"},
		{"unreadable file", "IncludeOptional locked/base.conf"},
		{"unreadable directory", "Include locked"},
		{"unreadable glob", "IncludeOptional locked/*.conf"},
		{"mismatched close", "</IfDefine>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "apache2.conf")
			writeApacheConf(t, filepath.Join(dir, "late.conf"), "Wrong\n")
			writeApacheConf(t, filepath.Join(dir, "rel", "late.conf"), "Wrong\n")
			locked := filepath.Join(dir, "locked")
			base := filepath.Join(locked, "base.conf")
			writeApacheConf(t, base, "ServerRoot /srv/new\n")
			withDeniedPaths(t, locked, base)
			writeApacheConf(t, main, tc.directive+"\nInclude late.conf\nAfter\n")
			got := assembleApacheConfigDetailed(main)
			last := got.Lines[len(got.Lines)-1]
			if got.ServerRoot != "" || last.ServerRoot != "" || strings.Contains(joined(assembledText(got.Lines)), "Wrong") {
				t.Fatalf("used a guessed base: %+v", got)
			}
			want := webConfigIssue{File: main, Line: 2, Target: "late.conf", Reason: "include base unknown"}
			if len(got.Issues) != 2 || got.Issues[1] != want {
				t.Fatalf("issues = %+v, want second issue %+v", got.Issues, want)
			}
		})
	}
}

func TestApacheAssemblyIncludeScopeBoundaries(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "apache2.conf")
	child := filepath.Join(dir, "child.conf")
	writeApacheConf(t, child, "</VirtualHost>\nChild\n<VirtualHost *:443>\nInner\n")
	writeApacheConf(t, main, "<VirtualHost *:80>\nInclude child.conf\nParent\n</VirtualHost>\nTail\n")
	got := assembleApacheConfigDetailed(main)
	want := []webConfigIssue{
		{File: child, Line: 1, Reason: "mismatched container"},
		{File: child, Line: 3, Reason: "unclosed container"},
	}
	if !reflect.DeepEqual(got.Issues, want) {
		t.Errorf("issues = %+v, want %+v", got.Issues, want)
	}
	var walked []string
	valid := walkApacheLines(got.Lines, func(_ apacheConfigLine, fields []string, ctx apacheLineContext) {
		walked = append(walked, fields[0]+"@"+strconv.Itoa(ctx.VHostID))
	})
	if valid || joined(walked) != "Child@1|Inner@2|Parent@1|Tail@0" {
		t.Errorf("walk = %v, valid %v", walked, valid)
	}
}

func TestApacheAssemblyRelativeMainPath(t *testing.T) {
	for _, rel := range []string{"apache2.conf", "conf/httpd.conf"} {
		t.Run(rel, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, rel)
			writeApacheConf(t, main, "Include site.conf\n")
			writeApacheConf(t, filepath.Join(dir, "site.conf"), "DocumentRoot htdocs\n")
			t.Chdir(filepath.Dir(main))
			got := assembleApacheConfigDetailed(filepath.Base(main))
			if got.ServerRoot != dir || len(got.Issues) != 0 {
				t.Fatalf("assembly = %+v, want root %q", got, dir)
			}
			requireApacheLocs(t, got.Lines, []apacheLoc{{filepath.Join(dir, "site.conf"), "DocumentRoot htdocs", 1, dir}})
		})
	}
}

func TestApacheAssemblyPartialGlob(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "httpd.conf")
	locked := filepath.Join(dir, "sites-b")
	a := filepath.Join(dir, "sites-a", "one.conf")
	c := filepath.Join(dir, "sites-c", "two.conf")
	writeApacheConf(t, main, "IncludeOptional sites-*/*.conf\nAfter\nServerRoot "+dir+"\nInclude late.conf\n")
	writeApacheConf(t, a, "ServerRoot "+dir+"\n")
	writeApacheConf(t, filepath.Join(locked, "hidden.conf"), "ServerRoot /srv/new\n")
	writeApacheConf(t, c, "Include late.conf\nIndependent\n")
	late := filepath.Join(dir, "late.conf")
	writeApacheConf(t, late, "Restored\n")
	withDeniedPaths(t, locked)
	got := assembleApacheConfigDetailed(main)
	if got.ServerRoot != dir || len(got.Issues) != 2 || got.Issues[0].Reason != "include directory unreadable" ||
		got.Issues[1] != (webConfigIssue{File: c, Line: 1, Target: "late.conf", Reason: "include base unknown"}) {
		t.Fatalf("assembly = %+v", got)
	}
	requireApacheLocs(t, got.Lines, []apacheLoc{
		{a, "ServerRoot " + dir, 1, ""},
		{c, "Independent", 2, ""},
		{main, "After", 2, ""},
		{main, "ServerRoot " + dir, 3, ""},
		{late, "Restored", 1, dir},
	})
}

func TestApacheAssemblyEmptyMainPath(t *testing.T) {
	t.Chdir(t.TempDir())
	writeApacheConf(t, "unrelated.conf", "ServerRoot /srv/other\n")
	got := assembleApacheConfigDetailed("")
	if len(got.Lines) != 0 || got.ServerRoot != "" || len(got.Issues) != 1 || got.Issues[0].File != "" || got.Issues[0].Line != 0 {
		t.Fatalf("empty main path should report a read failure, got %+v", got)
	}
}

func TestApacheAssemblyNestedUnclosedScopes(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "httpd.conf")
	outer := filepath.Join(dir, "outer.conf")
	inner := filepath.Join(dir, "inner.conf")
	writeApacheConf(t, main, "Include outer.conf\nServerRoot "+dir+"\nTail\n")
	writeApacheConf(t, outer, "<VirtualHost *:80>\nInclude inner.conf\n")
	writeApacheConf(t, inner, "<IfModule x>\nServerRoot "+dir+"\nInside\n")
	got := assembleApacheConfigDetailed(main)
	if got.ServerRoot != dir || len(got.Issues) != 3 || got.Issues[1].File != inner || got.Issues[2].File != outer {
		t.Fatalf("assembly = %+v", got)
	}
	var walked []string
	valid := walkApacheLines(got.Lines, func(_ apacheConfigLine, fields []string, ctx apacheLineContext) {
		walked = append(walked, fields[0]+"@"+strconv.Itoa(ctx.VHostID)+"/"+strconv.FormatBool(ctx.Condition != ""))
	})
	if valid || joined(walked) != "ServerRoot@1/true|Inside@1/true|ServerRoot@0/false|Tail@0/false" {
		t.Errorf("walk = %v, valid %v", walked, valid)
	}
}
