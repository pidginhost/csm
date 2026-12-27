//go:build mysqlintegration

package checks

import (
	"slices"
	"testing"
)

// The server's default collation can fold case, accents, or even whole
// characters. Only the whitespace stripped from the finding may differ.
func TestFindingNameMatchAcrossCollations(t *testing.T) {
	creds, root := newCMSServerSite(t, "CREATE TABLE names (id INT PRIMARY KEY, label VARCHAR(255))")
	for id, name := range []string{
		"lead", " lead ", "\u0085lead\u3000", "\u200alead\u202f",
		"LEAD", " l\u00e9ad ", "le\u200bad", "leadlead", "lead\u200b",
		"\u00a0\U0001f331\u00fc\u2003", "\u2002\u00df\u2029", "ss",
		"\u2000a\x00b\u205f", " a_b% ", " axb! ", " a_b%a_b% ",
		" \u200b ", " \u0301 ", " \u00ad ", " \u0000 ", " \u00a0 ",
	} {
		if _, err := root.Exec("INSERT INTO names VALUES (?, ?)", id, name); err != nil {
			t.Fatal(err)
		}
	}
	for finding, want := range map[string][]string{
		"lead":             {"0", "1", "2", "3"},
		"\U0001f331\u00fc": {"9"},
		"\u00df":           {"10"},
		"ss":               {"11"},
		`a\0b`:             {"12"},
		"a_b%":             {"13"},
		"\u200b":           {"16"},
		"\u0301":           {"17"},
		"\u00ad":           {"18"},
		`\0`:               {"19"},
	} {
		match, args := findingNameMatch("label", finding)
		got, err := runDBVerifyQueryAs(creds, "SELECT id FROM names WHERE "+match+" ORDER BY id", args...)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%q selected %v, want %v, error %v", finding, got, want, err)
		}
	}
}
