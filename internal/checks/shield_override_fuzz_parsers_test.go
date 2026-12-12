package checks

import (
	"strings"
	"testing"
)

func FuzzShieldApacheScope(f *testing.F) {
	f.Add("<IfModule LiteSpeed>", "</IfModule>")
	f.Add("<IfModule\t!mod_x.c>", "</IfModule>")
	f.Add("</IfModule>", "<Files index.php>")
	f.Add("<IfModule>", "</Files>")
	f.Fuzz(func(t *testing.T, open, closeTag string) {
		if strings.ContainsAny(open+closeTag, "\r\n") || strings.HasSuffix(open, "\\") {
			return
		}
		if tag, _, valid := parseApacheContainerTag(open); valid && tag.closing && strings.EqualFold(tag.name, "Files") {
			return
		}
		body := "<Files index.php>\n" + open + "\nphp_value auto_prepend_file /site/plugin.php\n" + closeTag + "\n</Files>\n"
		for _, o := range FindShieldOverrides(".htaccess", []byte(body)) {
			if o.Line == 3 {
				if !o.scoped {
					t.Fatalf("lost Files scope for %q", body)
				}
				return
			}
		}
		t.Fatalf("lost prepend directive for %q", body)
	})
}
