package checks

import (
	"context"
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestPHPHandlerRequiresAnActiveHandlerAndVersion(t *testing.T) {
	for _, tc := range []struct {
		name, data, settings, want string
		incomplete                 bool
	}{
		{"previous reply", `{"handlers":[{"version":"ea-php82","handler":"cgi","type":"cgi"}]}`, "", "ea-php82", false},
		{"handler type", `{"handlers":[{"version":"ea-php73","type":"CGI"},{"version":"ea-php81","handler":"fcgi"}]}`, "", "ea-php73", false},
		{"current selection wins", `{"version_handlers":[{"version":"ea-php82","current_handler":"lsapi"}],"handlers":[{"version":"ea-php82","handler":"cgi"}]}`, "", "", false},
		{"unrelated handler names", `{"version_handlers":[{"version":"ea-php82","current_handler":"cgi"}],"handlers":["lsapi","cgi"]}`, "", "ea-php82", false},
		{"partial reply", `{"version_handlers":[{"current_handler":"cgi"},{"version":"ea-php82","current_handler":"cgi"}]}`, "", "ea-php82", true},
		{"empty handler", `{"version_handlers":[{"version":"ea-php82","current_handler":" "}]}`, "", "", true},
		{"empty setting", "", "ea-php82.handler = \n", "", true},
		{"comment", "", "# ea-php82.handler = cgi\n", "", true},
		{"active setting", "", "ea-php82.handler = cgi\n", "ea-php82", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withMockOS(t, &mockOS{
				stat:     func(string) (os.FileInfo, error) { return fakeFileInfo{name: "litespeed"}, nil },
				readFile: func(string) ([]byte, error) { return []byte(tc.settings), nil },
			})
			withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) {
				if tc.data == "" {
					return nil, os.ErrNotExist
				}
				return []byte(`{"data":` + tc.data + `}`), nil
			}})
			ctx, gaps := withIncompleteCheckCollector(context.Background())
			got := CheckPHPHandler(ctx, &config.Config{}, nil)
			if gaps.contains("perf_php_handler") != tc.incomplete {
				t.Errorf("want incomplete=%t", tc.incomplete)
			}
			if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0].Details != "Affected PHP versions: "+tc.want) {
				t.Errorf("want CGI versions %q, got %+v", tc.want, got)
			}
		})
	}
}
