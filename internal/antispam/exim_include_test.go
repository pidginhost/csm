package antispam

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// cPanel's SRS option includes a root-only file that defines two macros, one
// of them a secret.
const (
	srsPath    = "/var/cpanel/exim_hidden/srs_config"
	srsSecret  = "c0ffee5ecretvalue"
	srsInclude = "# SRS settings\nSRSENABLED = 1\nSRS_SECRET = " + srsSecret + "\n"
	srsRouter  = "begin routers\ninbound_srs:\n  driver = redirect\n.ifdef SRSENABLED\n" +
		"  condition = ${if inbound_srs {$local_part} {SRS_SECRET}}\n.endif\n  data = $srs_recipient\n"
)

func testInclude(s string) EximIncludes { return EximIncludes{srsPath: NewSecret(s)} }

func withSRS(conf string) string {
	return "primary_hostname = mail.example.test\n.include_if_exists " + srsPath + "\n" + conf + srsRouter
}

func TestCheckHostFollowsMacroOnlyInclude(t *testing.T) {
	for name, content := range map[string]string{"present": srsInclude, "missing": ""} {
		t.Run(name, func(t *testing.T) {
			f := goodFacts()
			f.GeneratedConf = withSRS(f.GeneratedConf)
			f.EximIncludes = testInclude(content)
			if got := CheckHost(f); len(got) != 0 {
				t.Fatalf("macro-only include reported %d problems", len(got))
			}
		})
	}
}

func TestCheckHostRefusesUnfollowableIncludes(t *testing.T) {
	for _, tc := range []struct {
		name string
		conf func(string) string
		inc  EximIncludes
	}{
		{"not read", withSRS, EximIncludes{}},
		{"statement", withSRS, testInclude(srsInclude + "deny message = " + srsSecret + "\n")},
		{"nested include", withSRS, EximIncludes{srsPath: NewSecret(srsInclude + ".include_if_exists /etc/srs_more\n"), "/etc/srs_more": {}}},
		{"conditional", withSRS, testInclude(".ifdef CPANEL\n" + srsInclude + ".endif\n")},
		// The second line continues the first, so it defines nothing.
		{"continued definition", withSRS, testInclude("SRSENABLED = 1 \\\nSRS_SECRET = " + srsSecret + "\n")},
		{"plain include", func(c string) string { return strings.Replace(withSRS(c), ".include_if_exists", ".include", 1) }, testInclude(srsInclude)},
		{"relative path", func(c string) string { return ".include_if_exists srs_config\n" + c }, EximIncludes{"srs_config": NewSecret(srsInclude)}},
		{"path a macro can rewrite", func(c string) string { return ".include_if_exists /etc/SRS\n" + c }, EximIncludes{"/etc/SRS": NewSecret(srsInclude)}},
		{"unclean path", func(c string) string { return ".include_if_exists /etc/../etc/srs\n" + c }, EximIncludes{"/etc/../etc/srs": NewSecret(srsInclude)}},
		{"extra word", func(c string) string { return ".include_if_exists " + srsPath + " x\n" + c }, testInclude(srsInclude)},
		{"inside a continuation", func(c string) string {
			return "primary_hostname = a \\\n.include_if_exists " + srsPath + "\n" + c
		}, testInclude(srsInclude)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodFacts()
			f.GeneratedConf = tc.conf(f.GeneratedConf)
			f.EximIncludes = tc.inc
			got := CheckHost(f)
			if len(got) != 1 || got[0].Code != CodeUnverifiable || got[0].Severity != Temporary {
				t.Fatal("want one temporary unverifiable configuration problem")
			}
			if strings.Contains(got[0].Detail, srsSecret) {
				t.Error("detail repeats included text")
			}
		})
	}
}

// A followed include's values are checked where they are used, as if the
// definitions were written in place.
func TestIncludedMacroValuesAreChecked(t *testing.T) {
	f := goodFacts()
	f.GeneratedConf = withSRS(f.GeneratedConf) + "fwd:\n  driver = redirect\n  HIDDEN\n"
	f.EximIncludes = testInclude(srsInclude + "HIDDEN = condition = ${if >{$spam_score_int}{100}}\n")
	got := CheckHost(f)
	if len(got) != 1 || got[0].Code != CodeSpamScoreRules || got[0].Severity != Definite {
		t.Fatal("want one definite spam score problem")
	}
}

func TestCheckGeneratedFollowsMacroOnlyInclude(t *testing.T) {
	h := renderedHooks(t, enforceSettings())
	conf := ".include_if_exists " + srsPath + "\n" + rebuiltConf(h.Config, h.RCPT, h.Scan, h.Post)
	if err := CheckGenerated(conf, testInclude(srsInclude), h, "acl_smtp_rcpt", "acl_smtp_data"); err != nil {
		t.Fatal("rejected followed include")
	}
	err := CheckGenerated(conf, nil, h, "acl_smtp_rcpt", "acl_smtp_data")
	if !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("unread include: %v, want ErrUnverifiable", err)
	}
	blocks := map[string][]string{"": {h.Config}, "acl_smtp_rcpt": {h.RCPT}, "acl_smtp_data": {h.Scan, h.Post}}
	if err := CheckGeneratedBlocks(conf, testInclude(""), blocks); err != nil {
		t.Fatalf("restored blocks with a missing include: %v", err)
	}
}

func TestEximIncludePaths(t *testing.T) {
	conf := ".include_if_exists " + srsPath + "\n" +
		".include /etc/exim_extra\n" +
		".include_if_exists relative\n" +
		".include_if_exists /etc/SRS\n" +
		"  .include_if_exists /etc/indented\n" +
		".include_if_exists " + srsPath + "\n" +
		"# .include_if_exists /etc/commented\n"
	want := []string{srsPath, "/etc/indented"}
	if got := EximIncludePaths(conf); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestConditionalIncludedDefinitionsAreUnverifiable(t *testing.T) {
	for name, prefix := range map[string]string{
		"literal":  ".ifdef _HAVE_TLS\n",
		"expanded": "START = .ifdef _HAVE_TLS\nSTART\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := goodFacts()
			f.GeneratedConf = prefix + ".include_if_exists " + srsPath + "\n.endif\n" + f.GeneratedConf + "\nlog_selector = SCORE\n"
			f.EximIncludes = testInclude("SCORE = $spam_score_int\n")
			got := CheckHost(f)
			if len(got) != 1 || got[0].Code != CodeUnverifiable || got[0].Severity != Temporary {
				t.Fatal("conditional definitions must not produce a definite finding")
			}
		})
	}
}

func TestIncludeOrder(t *testing.T) {
	conf := "before = SCORE\nOLD = $spam_score_int\n.include_if_exists " + srsPath + "\nafter = SCORE\n"
	got, err := UngatedSpamUses(conf, testInclude("SCORE = OLD\n"))
	if err != nil || !slices.Equal(got, []int{4}) {
		t.Fatal("included definition must see earlier macros and affect only later lines")
	}
}

func TestEximIncludeDiagnosticsAreRedacted(t *testing.T) {
	inc := testInclude(srsInclude)
	f := HostFacts{EximIncludes: inc}
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal("cannot encode host facts")
	}
	for _, output := range []string{fmt.Sprintf("%+v", f), fmt.Sprintf("%#v", inc), string(data)} {
		if strings.Contains(output, srsSecret) {
			t.Error("formatted host facts disclose include contents")
		}
	}

	conf := ".include_if_exists " + srsPath + "\nbegin acl\nSRS_SECRET:\n" + MarkerBegin + "\nwarn\n" + MarkerEnd + "\n"
	blocks, err := LocateBlocks(conf, inc)
	if err != nil || len(blocks) != 1 || blocks[0].ACL != srsSecret {
		t.Fatal("could not locate the block in its macro-expanded ACL")
	}
	if err := CheckPlacement(blocks, "rcpt", "data"); err == nil || strings.Contains(err.Error(), srsSecret) {
		t.Fatal("misplaced block requires an error that omits its expanded ACL")
	}
}

func TestIncludePreservesPathBytes(t *testing.T) {
	conf := ".include_if_exists " + srsPath + "\u00a0\n"
	if len(EximIncludePaths(conf)) != 0 {
		t.Fatal("read a different filename after dropping non-ASCII whitespace")
	}
	if _, err := LocateBlocks(conf, testInclude(srsInclude)); !errors.Is(err, ErrUnverifiable) {
		t.Fatal("accepted a different include from the one Exim reads")
	}
}

func TestIncludeRejectsNUL(t *testing.T) {
	if _, err := LocateBlocks(withSRS(""), testInclude("FLAG = x\x00y\n")); !errors.Is(err, ErrUnverifiable) {
		t.Fatal("accepted macro text Exim truncates")
	}
}

func TestRepeatedIncludeSizeBound(t *testing.T) {
	const directive = ".include_if_exists " + srsPath + "\n"
	inc := testInclude("#" + strings.Repeat("x", MaxEximConfigBytes/2))
	if _, err := LocateBlocks(directive, inc); err != nil {
		t.Fatal("one include should fit the read bound")
	}
	if _, err := LocateBlocks(directive+directive, inc); !errors.Is(err, ErrUnverifiable) {
		t.Fatal("repeated includes exceeded the configuration read bound")
	}
}

func TestIncludeCannotIntroduceUnparsedPreprocessing(t *testing.T) {
	for name, tc := range map[string]struct{ defs, suffix string }{
		"definition":                       {"ALIAS = MODE = permit\n", "ALIAS\n"},
		"continuation":                     {"EMPTY =\n", "hostlist h = local\\EMPTY\n.include_if_exists /optional\n"},
		"branch switch":                    {"NEXT = .else\n", ".ifdef FLAG\nNEXT\n.endif\n"},
		"expanded comment in continuation": {"IGNORE = # skip\n", "option = x\\\nIGNORE\nend\n"},
		"split macro":                      {"READ = value\n", "option = RE\\\nAD\n"},
	} {
		t.Run(name, func(t *testing.T) {
			conf := ".include_if_exists " + srsPath + "\n" + tc.suffix
			_, err := UngatedSpamUses(conf, EximIncludes{srsPath: NewSecret(tc.defs), "/optional": {}})
			if !errors.Is(err, ErrUnverifiable) {
				t.Fatal("accepted ambiguous physical-line expansion")
			}
		})
	}
}

func TestIncludedMacroDefinitionOrder(t *testing.T) {
	const use = ".include_if_exists " + srsPath + "\nafter = VALUE\n"
	for name, tc := range map[string]struct {
		prefix, content string
		ok              bool
	}{
		"redefine":         {"VALUE = old\n", "VALUE == $spam_score_int\n", true},
		"redefine missing": {"", "VALUE == $spam_score_int\n", false},
		"duplicate":        {"VALUE = old\n", "VALUE = $spam_score_int\n", false},
		"shadowed name":    {"VAL = old\n", "VALUE = $spam_score_int\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			lines, err := UngatedSpamUses(tc.prefix+use, testInclude(tc.content))
			if tc.ok {
				if err != nil || !slices.Equal(lines, []int{3}) {
					t.Fatal("valid in-place redefinition lost")
				}
			} else if !errors.Is(err, ErrUnverifiable) {
				t.Fatal("accepted invalid included macro definition")
			}
		})
	}
}

func TestGeneratedIncludeRedefinitionProtectsMacroName(t *testing.T) {
	h := renderedHooks(t, enforceSettings())
	conf := "OPTION = .ifdef FEATURE\n.include_if_exists " + srsPath + "\n" + rebuiltConf(h.Config, h.RCPT, h.Scan, h.Post)
	if err := CheckGenerated(conf, testInclude("OPTION == yes\n"), h, "acl_smtp_rcpt", "acl_smtp_data"); err != nil {
		t.Fatal("substituted the name on the left of a redefinition")
	}
}
