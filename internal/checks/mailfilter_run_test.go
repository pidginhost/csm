package checks

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// Exim expands almost every text in a filter, and an expansion can run a
// command. Every row marked true ran it under exim -bf, except alias, fail,
// perl, dlfunc and readsocket. Those are off or fail there and stay reported.
func TestEximExpansionThatRunsACommandIsReported(t *testing.T) {
	const run = `${run{/home/u/x.sh}}`
	for script, want := range map[string]bool{
		`save "$home/mail/` + run + `"`:                                            true,
		`if "` + run + `" is x then finish endif`:                                  true,
		`if "x" matches "` + run + `" then finish endif`:                           true,
		`if personal alias "` + run + `" then finish endif`:                        true,
		`if foranyaddress "` + run + `" (a is a) then finish endif`:                true,
		`if a is b then finish elif ` + run + ` is x then finish endif`:            true,
		`mail to bob@example.com subject "` + run + `"`:                            true,
		`mail to bob@example.com text "` + run + `"`:                               true,
		`mail to bob@example.com text x once "` + run + `/x"`:                      true,
		`vacation text "` + run + `"`:                                              true,
		`logfile "` + run + `"`:                                                    true,
		`logwrite "` + run + `"`:                                                   true,
		`testprint "` + run + `"`:                                                  true,
		`headers charset "` + run + `"`:                                            true,
		`add "` + run + `" to n1`:                                                  true,
		`deliver bob@example.com errors_to "` + run + `"`:                          true,
		`fail text "` + run + `"`:                                                  true,
		`testprint "\x24{run{/home/u/x.sh}}"`:                                      true,
		`testprint "${r\x75n{/home/u/x.sh}}"`:                                      true,
		`testprint "${run {/home/u/x.sh}}"`:                                        true,
		`testprint "${run,preexpand {/home/u/x.sh}}"`:                              true,
		`testprint "${expand:${base64d:JHtydW57L2hvbWUvdS94LnNofX0=}}"`:            true,
		`testprint "${acl{/home/u/acl}}"`:                                          true,
		`testprint "${if acl{{/home/u/acl}}{y}{n}}"`:                               true,
		`testprint "${if !acl {{/home/u/acl}}{y}{n}}"`:                             true,
		`testprint "${perl{x}}"`:                                                   true,
		`testprint "${dlfunc{/home/u/x.so}{x}}"`:                                   true,
		`testprint "${readsocket{inet:192.0.2.1:25}{$message_body}}"`:              true,
		`testprint "${if acl\v{{x}}{y}{n}}"`:                                       true,
		`testprint "${ run{/home/u/x.sh}}"`:                                        true,
		`if "${lookup{zz}wildlsearch{/home/u/list}{y}{n}}" is y then finish endif`: true,
		`testprint "${if match_domain{zz}{wildlsearch;/home/u/list}{y}{n}}"`:       true,
		`testprint "${lc:${lookup{zz}lsearch{/home/u/list}}}"`:                     true,
		`testprint "${if and{{eq{a}{a}}{acl{{x}}}}{y}{n}}"`:                        true,
		`testprint "${map{a:b}{${run{/home/u/x.sh}}}}"`:                            true,
		// Harmless, but not on the short list of expansions CSM takes for that.
		`testprint "${hmac{md5}{x}{y}}"`: true,
		`if "${if def:h_X-Spam-Bar: {$h_X-Spam-Bar:}{none}}" contains "+++" then save "$home/mail/$domain/$local_part/.spam/" endif`: false,
		`if "${lc:$h_from:}" contains "x" then save "$home/mail/$domain/$local_part/.x/" endif`:                                      false,
		`mail to $reply_address subject "Re: ${length_60:${uc:$h_subject:}}" text "Hi ${quote_local_part:$sender_address}"`:          false,
		`logwrite "${if and{{eqi{$h_a:}{x}}{!match{$h_b:}{^y}}}{${lc:$h_c:}}{no}} ${sender_address} ${h_x-y:}"`:                      false,
		`logwrite "${if or {{def:sender_address}{>{$message_size}{10}}} {a}{b}}"`:                                                    false,
		`logwrite "${substr_0_3:$tod_log} ${domain:$h_from:} ${substr{0}{3}{$h_x:}} ${tr{$h_x:}{ab}{cd}}"`:                           false,
		`save "$home/mail/${lc:$h_subject:}/${if eq{$h_x:}{run}{a}{b}}" 660`:                                                         false,
		`save "$home/mail/example.com/bob/.${extract{1}{.}{$sender_address}}"`:                                                       false,
		`logwrite "$tod_log ${length_20:$h_subject:} $runrc $acl_m0"`:                                                                false,
		`mail to bob@example.com text "How to run acl {lists}, expand: more"`:                                                        false,
		`if $h_subject: contains "run {x}" then save "$home/mail/run/" endif`:                                                        false,
		`# ` + run: false,
	} {
		got := scoreFilterRules(mustParseEximFilter(t, script), filterMailbox{localPart: "bob", domain: "example.com"}, map[string]bool{"example.com": true}, nil)
		if !want {
			if len(got) != 0 {
				t.Errorf("%s: findings = %+v", script, got)
			}
			continue
		}
		if len(got) != 1 || got[0].check != "email_filter_pipe" || got[0].severity != alert.Critical || !strings.Contains(got[0].reason, "runs a command") {
			t.Errorf("%s: findings = %+v, want one email_filter_pipe", script, got)
		}
	}

	// A pipe is one finding, also when its command is an expansion.
	got := scoreFilterRules(mustParseEximFilter(t, `pipe "/bin/x `+run+`"`), filterMailbox{localPart: "bob", domain: "example.com"}, nil, nil)
	if len(got) != 1 {
		t.Errorf("findings = %+v", got)
	}
}
