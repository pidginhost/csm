package checks

import (
	"strings"
	"testing"
)

func FuzzHiddenAdminPlugin(f *testing.F) {
	f.Add(hiddenAdminPluginSource)
	f.Add("<?php /* Plugin Name: Example */")
	f.Add("<?php add_filter('pre_user_query', function (")
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 1<<16 {
			return
		}
		if hidesCreatedAdmin("<?php\n__halt_compiler();\n" + source) {
			t.Fatal("data after compiler halt authorized a move")
		}
		// Put arbitrary PHP in a callback while leaving the other facts intact.
		variant := strings.Replace(hiddenAdminPluginSource, "['Example_Tools', 'plugins']", source, 1)
		commented := strings.Replace(variant, "add_filter('all_plugins'", "add_filter /**/ ('all_plugins'", 1)
		if hidesCreatedAdmin(variant) != hidesCreatedAdmin(commented) {
			t.Fatal("comment changed the plugin verdict")
		}
	})
}
