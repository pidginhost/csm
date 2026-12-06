package antispam

import (
	"errors"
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

func withSRS(conf string) string {
	return "primary_hostname = mail.example.test\n.include_if_exists " + srsPath + "\n" + conf + srsRouter
}

func TestCheckHostFollowsMacroOnlyInclude(t *testing.T) {
	for name, content := range map[string]string{"present": srsInclude, "missing": ""} {
		t.Run(name, func(t *testing.T) {
			f := goodFacts()
			f.GeneratedConf = withSRS(f.GeneratedConf)
			f.EximIncludes = EximIncludes{srsPath: content}
			if got := CheckHost(f); len(got) != 0 {
				t.Fatalf("macro-only include reported %+v", got)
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
		{"statement", withSRS, EximIncludes{srsPath: srsInclude + "deny message = " + srsSecret + "\n"}},
		{"nested include", withSRS, EximIncludes{srsPath: srsInclude + ".include_if_exists /etc/srs_more\n", "/etc/srs_more": ""}},
		{"conditional", withSRS, EximIncludes{srsPath: ".ifdef CPANEL\n" + srsInclude + ".endif\n"}},
		// The second line continues the first, so it defines nothing.
		{"continued definition", withSRS, EximIncludes{srsPath: "SRSENABLED = 1 \\\nSRS_SECRET = " + srsSecret + "\n"}},
		{"plain include", func(c string) string { return strings.Replace(withSRS(c), ".include_if_exists", ".include", 1) }, EximIncludes{srsPath: srsInclude}},
		{"relative path", func(c string) string { return ".include_if_exists srs_config\n" + c }, EximIncludes{"srs_config": srsInclude}},
		{"path a macro can rewrite", func(c string) string { return ".include_if_exists /etc/SRS\n" + c }, EximIncludes{"/etc/SRS": srsInclude}},
		{"unclean path", func(c string) string { return ".include_if_exists /etc/../etc/srs\n" + c }, EximIncludes{"/etc/../etc/srs": srsInclude}},
		{"extra word", func(c string) string { return ".include_if_exists " + srsPath + " x\n" + c }, EximIncludes{srsPath: srsInclude}},
		{"inside a continuation", func(c string) string {
			return "primary_hostname = a \\\n.include_if_exists " + srsPath + "\n" + c
		}, EximIncludes{srsPath: srsInclude}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodFacts()
			f.GeneratedConf = tc.conf(f.GeneratedConf)
			f.EximIncludes = tc.inc
			got := CheckHost(f)
			if len(got) != 1 || got[0].Code != CodeUnverifiable || got[0].Severity != Temporary {
				t.Fatalf("got %+v, want one temporary %s", got, CodeUnverifiable)
			}
			if strings.Contains(got[0].Detail, srsSecret) {
				t.Errorf("detail repeats included text: %s", got[0].Detail)
			}
		})
	}
}

// A followed include's values are checked where they are used, as if the
// definitions were written in place.
func TestIncludedMacroValuesAreChecked(t *testing.T) {
	f := goodFacts()
	f.GeneratedConf = withSRS(f.GeneratedConf) + "fwd:\n  driver = redirect\n  HIDDEN\n"
	f.EximIncludes = EximIncludes{srsPath: srsInclude + "HIDDEN = condition = ${if >{$spam_score_int}{100}}\n"}
	got := CheckHost(f)
	if len(got) != 1 || got[0].Code != CodeSpamScoreRules || got[0].Severity != Definite {
		t.Fatalf("got %+v, want one definite %s", got, CodeSpamScoreRules)
	}
}

func TestCheckGeneratedFollowsMacroOnlyInclude(t *testing.T) {
	h := renderedHooks(t, enforceSettings())
	conf := ".include_if_exists " + srsPath + "\n" + rebuiltConf(h.Config, h.RCPT, h.Scan, h.Post)
	if err := CheckGenerated(conf, EximIncludes{srsPath: srsInclude}, h, "acl_smtp_rcpt", "acl_smtp_data"); err != nil {
		t.Fatalf("followed include: %v", err)
	}
	err := CheckGenerated(conf, nil, h, "acl_smtp_rcpt", "acl_smtp_data")
	if !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("unread include: %v, want ErrUnverifiable", err)
	}
	blocks := map[string][]string{"": {h.Config}, "acl_smtp_rcpt": {h.RCPT}, "acl_smtp_data": {h.Scan, h.Post}}
	if err := CheckGeneratedBlocks(conf, EximIncludes{srsPath: ""}, blocks); err != nil {
		t.Fatalf("restored blocks with a missing include: %v", err)
	}
}

func TestEximIncludePaths(t *testing.T) {
	conf := ".include_if_exists " + srsPath + "\n" +
		".include /etc/exim_extra\n" +
		".include_if_exists relative\n" +
		".include_if_exists /etc/SRS\n" +
		"  .include_if_exists /etc/indented\n" +
		"# .include_if_exists /etc/commented\n"
	want := []string{srsPath, "/etc/indented"}
	if got := EximIncludePaths(conf); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
