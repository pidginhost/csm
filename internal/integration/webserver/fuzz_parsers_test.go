package webserver

import (
	"strings"
	"testing"
)

func FuzzApachePHPModule(f *testing.F) {
	f.Add("Loaded Modules:\n php_module (shared)\n")
	f.Add("Loaded Modules:\n php7_module (static)\n php_module (shared)\n")
	f.Add("php_module (shared)\nLoaded Modules:\n proxy_fcgi_module (shared)\n")
	f.Add("Syntax OK\n")
	f.Fuzz(func(t *testing.T, dump string) {
		module, err := parseApachePHPModule(dump)
		if err == nil && !strings.Contains(dump, "Loaded Modules:") {
			t.Fatal("accepted missing module report")
		}
		if module != "" && (err != nil || module != "php_module" && module != "php7_module" && module != "php8_module" || !strings.Contains(dump, module)) {
			t.Fatal("selected an unknown or unreported PHP module")
		}
	})
}

func FuzzApacheIncludes(f *testing.F) {
	f.Add("Included configuration files:\n  (*) /etc/apache2/apache2.conf\n    (12) /etc/apache2/sites-enabled/example.conf\n")
	f.Add("  (*) /etc/apache2/apache2.conf\n    (2) /etc/apache2/site with spaces.conf\n      (1) /var/cache/csm/apache-challenge-site.conf\n")
	f.Add("  (*) /fixture/main.conf\n    (222) /fixture/guard.conf\n      (4) /fixture/child.inc\n    (4) /fixture/other.conf\n    (225) /fixture/site.conf\n")
	f.Add("Syntax OK\n")
	f.Fuzz(func(t *testing.T, dump string) {
		check := func(root *apacheInclude, err error) {
			if err != nil {
				return
			}
			if root == nil || root.line != 0 {
				t.Fatal("accepted dump without a root")
			}
			queue := []*apacheInclude{root}
			for len(queue) > 0 {
				node := queue[0]
				queue = queue[1:]
				if !strings.HasPrefix(node.path, "/") {
					t.Fatal("accepted a relative configuration path")
				}
				previous := 0
				for _, child := range node.children {
					if child.indent <= node.indent || child.line <= 0 || child.line < previous {
						t.Fatal("accepted an invalid include hierarchy")
					}
					previous = child.line
					queue = append(queue, child)
				}
			}
		}
		check(parseApacheIncludes(dump))
		check(parseApacheIncludeTree(dump, true))
	})
}

func FuzzModSecDiagnostic(f *testing.F) {
	f.Add("AH00526: Syntax error on line 21 of /etc/httpd/site.conf:")
	f.Add("nginx: [emerg] unknown directive in /etc/nginx/site.conf:17")
	f.Add("nginx: [emerg] Rules error. File: /etc/nginx/test.rules. Line: 8.")
	f.Add("2026/12/24 18:36:16 [emerg] 7#7: unknown directive in /etc/nginx/site.conf:17")
	f.Add("Syntax error on line 1 of /" + strings.Repeat("x", 2048))
	f.Fuzz(func(t *testing.T, diagnostic string) {
		got := modSecDiagnostic([]byte(diagnostic))
		if len(got) > 2048 || strings.ContainsAny(strings.TrimPrefix(got, "\n"), "\r\n\x00") {
			t.Fatal("unbounded or multiline diagnostic")
		}
		withDump := diagnostic + "\n# configuration file /etc/nginx/site.conf:\nSyntax error on line 7 of /site.conf"
		if modSecDiagnostic([]byte(withDump)) != got {
			t.Fatal("configuration dump influenced diagnostic")
		}
	})
}
