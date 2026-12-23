package wpcheck

import (
	"path/filepath"
	"strings"
	"testing"
)

func FuzzScannedPackage(f *testing.F) {
	f.Add("/home/alice/public_html/wp-includes/load.php")
	f.Add("/home/alice/public_html/wp-content/plugins/kit/main.php")
	f.Add("/home/alice/public_html/wp-content/plugins/kit/..index.php")
	f.Add("/home/alice/public_html/wp-content/uploads/../plugins/kit/main.php")
	f.Add("/home/alice/public_html/index.php")
	f.Fuzz(func(t *testing.T, path string) {
		v := scannedPackage(path)
		if v.Kind == KindNone {
			return
		}
		if !filepath.IsAbs(v.Root) || !filepath.IsLocal(v.Rel) || filepath.Join(v.Root, v.Rel) != path || strings.Contains(path, "/wp-content/uploads/") {
			t.Fatalf("ambiguous package path %q: %+v", path, v)
		}
	})
}
