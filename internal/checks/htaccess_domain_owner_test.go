package checks

import (
	"os"
	"testing"
)

func TestErrorDocumentRespectsMappedSubdomainOwner(t *testing.T) {
	withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
		if name == userdataDomainsPath {
			return []byte("flowers.example: web1023==root==main==flowers.example==/home/web1023/public_html\n" +
				"shop.flowers.example: web1024==root==main==shop.flowers.example==/home/web1024/public_html\n" +
				"help.shop.flowers.example: web1023==root==addon==flowers.example==/home/web1023/help\n"), nil
		}
		return nil, os.ErrNotExist
	}})
	for host, want := range map[string]int{
		"flowers.example":           0,
		"www.flowers.example":       0,
		"shop.flowers.example":      1,
		"www.shop.flowers.example":  1,
		"help.shop.flowers.example": 0,
	} {
		f, r := AuditHtaccessContent("/home/web1023/public_html/.htaccess", []byte("ErrorDocument 404 https://"+host+"/missing\n"))
		if len(f) != want || len(r) != want {
			t.Errorf("%s: got %d findings and %d removals, want %d", host, len(f), len(r), want)
		}
	}
}
