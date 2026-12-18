package signatures

import "testing"

func TestRealtimeOpenBasedirParent(t *testing.T) {
	scanner := loadShippedScanner(t)
	for _, tc := range []struct {
		name, sample string
		want         bool
	}{
		{"parent", `ini_set('open_basedir','..'); chdir('..');`, true},
		{"alias", `@INI_ALTER("open_basedir", "../"); @chdir("../");`, true},
		{"relative segments", `ini_set('open_basedir', './..'); chdir('./../..');`, true},
		{"comments", `ini_set(/* setting */ 'open_basedir', "../"); chdir /* parent */ ('..');`, true},
		{"sibling project", `ini_set('open_basedir','../fixtures'); chdir('../fixtures');`, false},
		{"dot directory", `ini_set('open_basedir','..cache'); chdir('..');`, false},
		{"unrelated build directory", `ini_set('open_basedir','..'); chdir('../build');`, false},
		{"method", `$config->ini_set('open_basedir','..'); chdir('..');`, false},
		{"diagnostics", `ini_get('open_basedir'); chdir('..'); glob('*');`, false},
	} {
		if got := yamlRuleFired(scanner, "php_open_basedir_bypass", "<?php "+tc.sample, ".php"); got != tc.want {
			t.Errorf("%s: match = %v, want %v", tc.name, got, tc.want)
		}
	}
}
