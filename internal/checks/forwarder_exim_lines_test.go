package checks

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

// Exim resolved every one of these shapes to the wanted destination.
func TestParseValiasEntriesFollowsEximLineRules(t *testing.T) {
	const pipe = "|/home/u/x.sh"
	for name, tc := range map[string]struct{ content, local, dest string }{
		"plain":                 {"bob@example.com: \"" + pipe + "\"\n", "bob", pipe},
		"continuation":          {"bob@example.com:\n \"" + pipe + "\"\n", "bob", pipe},
		"tab continuation":      {"bob@example.com:\n\t\"" + pipe + "\"\n", "bob", pipe},
		"carriage return":       {"bob@example.com:\n\r\"" + pipe + "\"\n", "bob", pipe},
		"vertical tab":          {"bob@example.com:\n\v\"" + pipe + "\"\n", "bob", pipe},
		"no colon":              {"bob@example.com \"" + pipe + "\"\n", "bob", pipe},
		"space before colon":    {"bob@example.com : \"" + pipe + "\"\n", "bob", pipe},
		"quoted key":            {"\"b:ob@example.com\": \"" + pipe + "\"\n", "b:ob", pipe},
		"quoted key, no colon":  {"\"bob@example.com\"\"" + pipe + "\"\n", "bob", pipe},
		"escaped key":           {"\"\\x62ob@example.com\": \"" + pipe + "\"\n", "bob", pipe},
		"outside address":       {"bob@example.com: bob@example.com,\n evil@drop.example\n", "bob", "evil@drop.example"},
		"colon in continuation": {"bob@example.com: bob@example.com,\n \"" + pipe + " a:b\"\n", "bob", pipe + " a:b"},
		"quote across lines":    {"bob@example.com: \"" + pipe + "\n a\"\n", "bob", pipe + " a"},
		"last line":             {"x: y\nbob@example.com:\n \"" + pipe + "\"", "bob", pipe},
		"nul ends a line":       {"bob@example.com:\x00\n\"" + pipe + "\"\n", "bob", pipe},
		"nul ends a key":        {"bob@example.com\x00\n\"" + pipe + "\"\n", "bob", pipe},
		"nul ends a command":    {"bob@example.com: |/usr/local/cpanel/bin/autorespond\x00\n.sh\n", "bob", "|/usr/local/cpanel/bin/autorespond.sh"},
		"nul in a long line":    {"bob@example.com:\x00" + strings.Repeat("x", 4095-17) + "\"" + pipe + "\"\n", "bob", pipe},
		"comma, single quotes":  {"bob@example.com: 'x, " + pipe + ", y'\n", "bob", pipe},
		"comma, comment quotes": {"bob@example.com: x (\")@example.com, " + pipe + ", y (\")@example.com\n", "bob", pipe},
		"comma, escaped quotes": {"bob@example.com: \\\"@example.com, " + pipe + ", \\\"@example.com\n", "bob", pipe},
		// Exim documents comment and blank lines as ignored inside an entry
		// but drops the rest of the entry. Reporting it is the safe side.
		"after a comment":  {"bob@example.com: \"" + pipe + "\"\n# note\n evil@drop.example\n", "bob", "evil@drop.example"},
		"before a comment": {"bob@example.com: \"" + pipe + "\"\n# note\n evil@drop.example\n", "bob", pipe},
		"after a blank":    {"bob@example.com:\n\n evil@drop.example\n", "bob", "evil@drop.example"},
	} {
		t.Run(name, func(t *testing.T) {
			entries, err := ParseValiasEntries(strings.NewReader(tc.content), "example.com")
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if e.LocalPart == tc.local && e.Domain == "example.com" && e.Dest == tc.dest {
					return
				}
			}
			t.Fatalf("entries = %+v, want %s -> %s", entries, tc.local, tc.dest)
		})
	}
}

func TestParseValiasEntriesIgnoresIndentedFirstLine(t *testing.T) {
	entries, err := ParseValiasEntries(strings.NewReader(" evil@drop.example\n# c\n x: y@drop.example\nbob: carol\n"), "example.com")
	if err != nil || len(entries) != 1 || entries[0] != (ValiasEntry{LocalPart: "bob", Domain: "example.com", Dest: "carol"}) {
		t.Fatalf("entries = %+v, err = %v", entries, err)
	}
}

// Exim drops comments from an address, closed or not.
func TestIsExternalDestReadsPastComments(t *testing.T) {
	local := map[string]bool{"example.com": true}
	for dest, want := range map[string]bool{
		"evil@drop.example (@example.com":     true,
		"evil@drop.example (\\)@example.com":  true,
		"evil@drop.example ((x)@example.com)": true,
		"bob@example.com (@drop.example)":     false,
		"bob@example.com (Bob)":               false,
		`"a(b"@example.com`:                   false,
	} {
		if got := IsExternalDest(dest, local); got != want {
			t.Errorf("IsExternalDest(%q) = %v, want %v", dest, got, want)
		}
	}
}

func TestAuditReportsContinuedForwarders(t *testing.T) {
	db := withTestStore(t)
	if err := db.SetMetaString("email:fwd_last_refresh", "2026-06-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	path := writeValiasFixture(t, "example.com",
		"bob@example.com:\n \"|/home/u/x.sh\"\ncarol@example.com: carol@example.com,\n evil@drop.example\n"+
			"dave@example.com:\n \"|/usr/local/cpanel/bin/autorespond dave@example.com /home/u/.autorespond\"\n")
	got := auditValiasFile(path, "example.com", map[string]bool{"example.com": true}, &config.Config{})
	if len(got) != 2 || got[0].Check != "email_pipe_forwarder" || got[1].Check != "email_suspicious_forwarder" {
		t.Fatalf("findings = %+v, want the pipe and the outside address", got)
	}
}
