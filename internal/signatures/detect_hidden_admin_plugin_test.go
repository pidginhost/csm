package signatures

import (
	"strings"
	"testing"
)

// hiddenAdminPluginLines hold one fact each. Neither engine may report the
// plugin when any of them is missing.
var hiddenAdminPluginLines = []string{
	"$uid = wp_insert_user($account);",
	"$account = ['user_login' => $login, 'role' => 'administrator'];",
	"add_filter('pre_user_query', 'example_users');",
	"$q->query_where .= $hidden;",
	"add_filter('all_plugins', 'example_plugins');",
	"$slug = plugin_basename(__FILE__);",
	"$wpdb->update($wpdb->users, ['user_registered' => $old], ['ID' => $uid]);",
}

func checkHiddenAdminPluginSamples(t *testing.T, matches func(source string) bool) {
	t.Helper()
	sample := func(lines []string) string { return "<?php\n" + strings.Join(lines, "\n") + "\n" }
	if !matches(sample(hiddenAdminPluginLines)) {
		t.Error("the hidden administrator plugin was not detected")
	}
	alternative := append([]string(nil), hiddenAdminPluginLines...)
	alternative[0] = "$uid = wp_create_user($login, $pass);"
	alternative[1] = "$user->set_role( \"administrator\" );"
	alternative[6] = "wfConfig::set('adminUserList', $rest);"
	if !matches(sample(alternative)) {
		t.Error("the variant that edits a scanner's list was not detected")
	}
	commented := strings.NewReplacer(
		"wp_insert_user(", "wp_insert_user /* import */ (",
		"'role' =>", "'role' /**/ =>",
		"add_filter(", "add_filter // hook\n ( /**/ ",
		"->query_where", "-> /* SQL */ query_where",
		"plugin_basename(", "plugin_basename( /**/ ",
		"->update(", "->update /* date */ (",
	).Replace(sample(hiddenAdminPluginLines))
	if !matches(commented) {
		t.Error("comments between PHP tokens lost the match")
	}
	for i, line := range hiddenAdminPluginLines {
		rest := append(append([]string(nil), hiddenAdminPluginLines[:i]...), hiddenAdminPluginLines[i+1:]...)
		if matches(sample(rest)) {
			t.Errorf("detected without %q", line)
		}
	}
}

func TestHiddenAdminPluginSignature(t *testing.T) {
	checkHiddenAdminPluginSamples(t, func(source string) bool {
		match, ok := scanRepoRules(t, []byte(source))["wp_hidden_admin_plugin"]
		if ok && match.Category != "backdoor" {
			t.Error("a text match can move a high-entropy plugin before YARA checks executable evidence")
		}
		return ok
	})
}
