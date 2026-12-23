package phpshield

import (
	"slices"
	"testing"
)

// Each file makes PHP 7.4, 8.3 or both load /x.php.
func TestPrependSettingsFollowPHPScanner(t *testing.T) {
	const set = "auto_prepend_file=/x.php"
	for name, before := range map[string]string{
		"after a section":          "[a] ",
		"quoted section end":       "[\"]\"] ",
		"escaped section end":      "[a\\]] ",
		"longest section match":    "[$\\\\]] ",
		"bare name and tab":        "a\t",
		"hash is not a comment":    "#\t",
		"empty single quotes":      "a=''\t",
		"NUL ends the value":       "a=x\x00",
		"escaped quote ends line":  "a=\"x\\\"\n",
		"two escaped quotes":       "a=\"\\\"\\\"\r",
		"dollar takes the quote":   "a=$\"\r",
		"longest value match":      "a=$\\$\"\r",
		"quote in a fallback":      "a=\"${xy:-\"b\"}\"\n",
		"closed only before PHP 8": "a=\"\\\\\" \"\r",
		"no variable before PHP 8": "a=\"\\\\${\"\r",
		"closed only since PHP 8":  "a=\"\\\\\" \r",
	} {
		data := before + set
		got := PrependSettings([]byte(data))
		if len(got) != 1 || got[0].Value != "/x.php" || data[got[0].End:] != "" {
			t.Errorf("%s: %q gives %+v", name, data, got)
		}
	}
	for name, data := range map[string]string{
		"comment":                 "; a\t" + set + "\n",
		"comment after a value":   "a=1 ;\t" + set + "\n",
		"double quotes":           "a=\"\r" + set + "\r\"\n",
		"single quotes":           "a='\r" + set + "\r'\n",
		"another name":            "# " + set + "\n",
		"unclosed single quote":   "a='\r" + set + "\n",
		"last line is a comment":  "a=1;\t" + set,
		"PHP stops at a bad name": "a=${\n}\n" + set + "\n",
		"PHP stops in a section":  "[a\n" + set + "\n",
	} {
		if got := PrependSettings([]byte(data)); len(got) != 0 {
			t.Errorf("%s: %q gives %+v", name, data, got)
		}
	}
}

// When PHP versions disagree, no setting may count as confirmed.
func TestPrependSettingsDoubtfulQuotes(t *testing.T) {
	data := []byte("auto_prepend_file=/a.php\ra=\"\\\\\" \rauto_prepend_file=/x.php\r\"\r")
	got := PrependSettings(data)
	if len(got) != 2 || slices.ContainsFunc(got, func(s INISetting) bool { return s.ExactKey }) {
		t.Fatalf("settings = %+v, want two unconfirmed", got)
	}
}

func TestPrependSettingsUnclosedQuote(t *testing.T) {
	got := PrependSettings([]byte("auto_prepend_file=\"/home/alice/wordfence-waf.phpx"))
	if len(got) != 1 || got[0].Value != "\"/home/alice/wordfence-waf.phpx" {
		t.Fatalf("settings = %+v", got)
	}
}

func TestPrependSettingsTrailingBlanks(t *testing.T) {
	for data, want := range map[string]string{
		"/s.php \n": "/s.php", "/s.php\t; x\n": "/s.php", "\"/s.php\" ": "/s.php",
		"/s.php ": "/s.php ", "/s.php\t\x00": "/s.php\t",
	} {
		if got := PrependSettings([]byte("auto_prepend_file= " + data)); len(got) != 1 || got[0].Value != want {
			t.Errorf("%q gives %+v, want %q", data, got, want)
		}
	}
}

// Each heading was checked against PHP 7.4 and 8.3.
func TestPrependSettingsFollowPHPSections(t *testing.T) {
	const set = "\nauto_prepend_file=/x.php\n"
	for heading, scoped := range map[string]bool{
		"[PHP]": false, "[ PATH=/x]": false, "[a PATH=/x]": false, `[\PATH=/x]`: false, "[]": false,
		`["PHP"]`: false, "['Date']": false, `[P"H"P]`: false, `[P"AT"H=/x]`: true, `["" PATH=/x]`: true, `["PA" TH=/x]`: true, `[ "PATH=/x"]`: true, "[\t\"HOST=a\"]": true,
		"[PATH=/x]": true, "[PATH /x]": true, "[PATHx]": true, "[hosting]": true, "[HOST=a]b": true,
		`["PATH=/x"]`: true, "['HOST=a']": true, "[${U}PATH=/x]": true, "[a][HOST=b]": true,
		"[PATH=/x]\n[y]": true, "[HOST=a]\n[PHP]\n[y]": true,
	} {
		got := PrependSettings([]byte(heading + set))
		if len(got) != 1 || got[0].Scoped != scoped {
			t.Errorf("%q: got %+v, want scoped %v", heading, got, scoped)
		}
	}
}

func TestPinnedDirsAfterQuotedOrdinaryHeading(t *testing.T) {
	body := IniContent("/s.php", []string{"/home", "/srv"}) + "[\"PHP\"]\nauto_prepend_file=none\n"
	if got := PinnedDirs([]byte(body), "/s.php"); !slices.Equal(got, []string{"/home"}) {
		t.Fatalf("pins after the override = %v, want /home only", got)
	}
}

func TestPrependSettingsRequireReachableKeys(t *testing.T) {
	const set = "auto_prepend_file=/x.php\n"
	for prefix, reachable := range map[string]bool{
		"\ufeff[PHP]\n": true, "label\t": true, "a[key]=value\n": true, "a=x\x00": true,
		"a[key]\n": false, "a[key] ": false, "=value\n": false, "(\n": false,
	} {
		got := PrependSettings([]byte(prefix + set))
		if len(got) != 1 || got[0].Value != "/x.php" || got[0].ExactKey != reachable {
			t.Errorf("%q: got %+v, want reachable %v", prefix, got, reachable)
		}
	}
}
