package signatures

import (
	"strings"
	"testing"
)

func TestForgeRejectsPartialVersion(t *testing.T) {
	for name, rt := range map[string]*forgeRoundTripper{
		"pointer":  {latestPointer: []byte("v1" + strings.Repeat(" ", 126) + "invalid")},
		"release":  {releases: []byte(`{"tag_name":"v1"}` + strings.Repeat(" ", 1<<20))},
		"trailing": {releases: []byte(`{"tag_name":"v1"}{}`)},
	} {
		t.Run(name, func(t *testing.T) {
			swapDefaultTransport(t, rt)
			if tag, err := forgeResolveLatestTag("https://mirror.example/{version}/rules.zip", "core"); err == nil || tag != "" {
				t.Errorf("tag %q, error %v", tag, err)
			}
		})
	}
}

func TestForgeRefusesOversizeArchive(t *testing.T) {
	swapDefaultTransport(t, &forgeRoundTripper{zipBody: make([]byte, forgeMaxZIPSize+1)})
	if data, err := forgeDownload("https://mirror.example/rules.zip"); err == nil || data != nil {
		t.Fatalf("got %d bytes, err=%v", len(data), err)
	}
}
