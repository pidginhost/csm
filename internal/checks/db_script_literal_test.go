package checks

import (
	"slices"
	"strings"
	"testing"
)

func TestLiteralScriptHostBeforeBackslash(t *testing.T) {
	for host, want := range map[string]string{
		"example":       "example",
		"example:443":   "example:443",
		"0xcb.0x.113.9": "203.0.113.9",
	} {
		value := `<script src="https://` + host + `\news.js"></script>`
		if got := extractMaliciousScriptURL(value); got != "https://"+want+"/news.js" || !hasMaliciousExternalScriptInPost(value) {
			t.Errorf("missed literal host %q, got %q", host, got)
		}
	}
}

func TestScriptServiceAtPrivateSuffix(t *testing.T) {
	for _, domain := range knownBadExfilHosts {
		host := strings.TrimPrefix(domain, ".")
		value := `<script src='https://` + host + `\n.example.com/a.js'></script>`
		if got := extractMaliciousScriptURL(value); got != "https://"+host+"/n.example.com/a.js" || !hasMaliciousExternalScriptInPost(value) {
			t.Errorf("missed service %q, got %q", host, got)
		}
	}
}

func TestNumericScriptHostWithSlashInQuery(t *testing.T) {
	const value = `<script src="\/3405803785?path=/app.js"></script>`
	if got := extractMaliciousScriptURL(value); got != "//3405803785?path=/app.js" || !hasMaliciousExternalScriptInPost(value) {
		t.Errorf("numeric host reported as %q", got)
	}
}

func TestOrdinaryStoredScriptPaths(t *testing.T) {
	for value, want := range map[string][]string{
		`{"html":"<script src=\"\/wp-content\/app.js?path=/assets\"><\/script>"}`:      nil,
		`{"html":"<script src='\/wp-includes/js/app.js'><\/script>"}`:                  nil,
		`{"html":"<script src=\"https:\/\/cdn&#46;example.com\/app.js\"><\/script>"}`:  {"cdn.example.com"},
		`{"html":"<script src=\"https:\/\/cdn\\n.example.com\/app.js\"><\/script>"}`:   {"cdn.example.com"},
		`{"html":"<script src='https:\/\/pay_load.example%2ecom\/app.js'><\/script>"}`: {"pay_load.example.com"},
	} {
		if got := extractMaliciousScriptURL(value); got != "" || hasMaliciousExternalScriptInPost(value) {
			t.Errorf("reported %s as %q", value, got)
		}
		if got := externalScriptHosts(value); !slices.Equal(got, want) {
			t.Errorf("hosts in %s: got %q, want %q", value, got, want)
		}
	}
}

func TestNewLiteralScriptHostBesideKnownHost(t *testing.T) {
	rows := []string{`<script src="https://known.example.org/a.js"></script>`}
	scan := optionScan(t, &rows)
	if got := scan(); len(got) != 0 {
		t.Fatalf("baseline: %q", got)
	}
	rows[0] = `<script src='https://news.example.com\n@known.example.org/a.js'></script>`
	if got := scan(); !slices.Equal(got, []string{"db_options_new_external_script news.example.com"}) {
		t.Errorf("changed loader: %q", got)
	}
	if got := scan(); len(got) != 0 {
		t.Errorf("unchanged loader: %q", got)
	}
}

// Browsers accept names that are not valid host names, such as pay_load.
func TestScriptHostsOnlyABrowserAccepts(t *testing.T) {
	for host, want := range map[string]string{
		"pay_load.example%2etk":  "pay_load.example.tk",
		"pay_load.example。tk":    "pay_load.example.tk",
		"-loader.example%2etk":   "-loader.example.tk",
		"lo--ader.example%2Etk":  "lo--ader.example.tk",
		"PAY_LOAD.example%2etk.": "pay_load.example.tk",
	} {
		for _, start := range []string{`\/`, "https://"} {
			value := `<script src='` + start + host + `/a.js'></script>`
			_, rest, _ := strings.Cut(extractMaliciousScriptURL(value), "//")
			if authorityHost(rest) != want || !hasMaliciousExternalScriptInPost(value) {
				t.Errorf("%s: host %q, want %q", value, authorityHost(rest), want)
			}
		}
	}
}

func TestInvalidScriptHostMapping(t *testing.T) {
	for _, host := range []string{
		"cdn.example.com%2Fasset.tk",
		"cdn.example.com%3Fasset.tk",
		"cdn.example.com%23asset.tk",
		"asset.tk%40cdn.example.com",
		"cdn.example.com%3A443",
		"asset%20name.example.com",
		"asset%0Aname.example.com",
		"cdn.example.com\uff0fasset.tk",
		"a\u05d0.example%2ecom",
	} {
		address := "https://" + host + "/a.js"
		value := `<script src="` + address + `"></script>`
		if got := extractMaliciousScriptURL(value); got != address || !hasMaliciousExternalScriptInPost(value) {
			t.Errorf("invalid host in %q reported as %q", address, got)
		}
		if got := externalScriptHosts(value); len(got) != 0 {
			t.Errorf("invalid host in %q entered inventory as %q", address, got)
		}
	}
}

// url.Parse already decodes %25. Mapping it to a second escape first
// would turn an inventory entry into an unparseable URL.
func TestScriptHostEscapedPercent(t *testing.T) {
	const value = `<script src="https://asset%252ename.example.com/a.js"></script>`
	if got := extractMaliciousScriptURL(value); got != "" || hasMaliciousExternalScriptInPost(value) {
		t.Errorf("reported a double-encoded host as %q", got)
	}
	if got := externalScriptHosts(value); !slices.Equal(got, []string{"asset%2ename.example.com"}) {
		t.Errorf("unexpected hosts: %q", got)
	}
}

func TestStoredScriptEncodedPathSeparator(t *testing.T) {
	const value = `{"html":"<script src='\/2024%2F12/js/app.js'><\/script>"}`
	if got := extractMaliciousScriptURL(value); got != "" || hasMaliciousExternalScriptInPost(value) {
		t.Errorf("reported a local script path as %q", got)
	}
}
