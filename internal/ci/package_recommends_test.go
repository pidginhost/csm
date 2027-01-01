package ci

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// A confirmation window saves and restores the firewall table with nft, and
// minimal server images do not ship it.
func TestPackagesRecommendNFTables(t *testing.T) {
	body, err := os.ReadFile("../../build/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Overrides map[string]struct {
			Recommends []string `yaml:"recommends"`
		} `yaml:"overrides"`
	}
	if err := yaml.Unmarshal(body, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"rpm", "deb"} {
		if got := manifest.Overrides[format].Recommends; !slices.Contains(got, "nftables") {
			t.Errorf("%s recommends %v, want nftables in it", format, got)
		}
	}
}
