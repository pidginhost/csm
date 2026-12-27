package checks

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const pinnedWPRow = "example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "ea-php74"

func TestWPCLIRetryChecksOwnerAgain(t *testing.T) {
	for _, step := range []string{"option get", "plugin list"} {
		t.Run(step, func(t *testing.T) {
			_, config := wpCLISite(t, "public_html", pinnedWPRow)
			withInstalledPHPBins(t, wpCLIPHP74)
			changed := false
			_, _, err := wpCLICommands(t, config, func(command string) ([]byte, error) {
				if changed {
					t.Fatal("started another command after the login disappeared")
				}
				if strings.Contains(command, step) {
					changed = true
					withMockPasswd(t, "")
					return nil, exitStatus(1)
				}
				return answerPlugins(command)
			})
			if !changed || err == nil || commandRefused(err) {
				t.Fatalf("want owner lookup failure, changed=%t, err=%v", changed, err)
			}
		})
	}
}

func TestWPCLIRetryKeepsExecutionFailure(t *testing.T) {
	for _, failure := range []error{context.DeadlineExceeded, context.Canceled, errCommandOutputTooLarge} {
		t.Run(failure.Error(), func(t *testing.T) {
			_, config := wpCLISite(t, "public_html", pinnedWPRow)
			withInstalledPHPBins(t, wpCLIPHP74)
			_, _, err := wpCLICommands(t, config, func(command string) ([]byte, error) {
				if !strings.Contains(command, "plugin list") {
					return answerPlugins(command)
				}
				if strings.Contains(command, wpCLIPHP74) {
					return []byte("Error: WP-CLI requires PHP"), exitStatus(1)
				}
				return nil, failure
			})
			if !errors.Is(err, failure) || commandRefused(err) {
				t.Fatalf("want retry failure %v, got %v", failure, err)
			}
		})
	}
}

func TestWPCLIRetryUnreadablePluginList(t *testing.T) {
	for _, output := range []string{"", "notice", "null", "[{}]", "[]"} {
		t.Run(output, func(t *testing.T) {
			_, config := wpCLISite(t, "public_html", pinnedWPRow)
			withInstalledPHPBins(t, wpCLIPHP74)
			site, calls, err := wpCLICommands(t, config, func(command string) ([]byte, error) {
				if strings.Contains(command, "plugin list") && strings.Contains(command, wpCLIPHP74) {
					return []byte(output), nil
				}
				return answerPlugins(command)
			})
			if output == "[]" {
				if err != nil || len(calls) != 2 || len(site.Plugins) != 0 {
					t.Fatalf("valid empty list: %d calls, %+v, %v", len(calls), site, err)
				}
			} else if err != nil || len(calls) != 3 || len(site.Plugins) != 1 || site.Plugins[0].Slug != "a" {
				t.Fatalf("want the default PHP inventory, got %d calls, %+v, %v", len(calls), site, err)
			}
		})
	}
}

func TestWPCLIUsesWildcardDocumentRoot(t *testing.T) {
	_, config := wpCLISite(t, "public_html/shops/blog", pinnedWPRow,
		"*.example.com: alice==root==sub==example.com==%HOME%/public_html/shops"+vhostRowEnd+"ea-php73")
	withInstalledPHPBins(t, wpCLIPHP73, wpCLIPHP74)
	_, calls, err := wpCLICommands(t, config, answerPlugins)
	if err != nil || len(calls) != 2 {
		t.Fatalf("inventory made %d calls, error %v", len(calls), err)
	}
	for _, call := range calls {
		if !strings.Contains(call, "WP_CLI_PHP="+wpCLIPHP73+" ") {
			t.Errorf("ignored the wildcard site's PHP selection: %s", call)
		}
	}
}
