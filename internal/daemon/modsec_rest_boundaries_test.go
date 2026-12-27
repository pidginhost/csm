package daemon

import (
	"regexp"
	"strings"
	"testing"
)

// A plugin route under another REST namespace, or a longer endpoint with
// the same prefix, does not call the protected endpoint.
func TestModSecRESTEndpointBoundaries(t *testing.T) {
	directive := regexp.MustCompile(`(?m)^SecRule REQUEST_FILENAME "@rx ([^"]+)"`)
	arg := regexp.MustCompile(`^SecRule "ARGS_(?:GET|POST):[^"]+" "@rx ([^"]+)"`)
	for id, route := range map[int]string{9900102: "/reallysimplessl/v1/two_fa/skip_onboarding", 9900120: "/wpcoder/v1/preview", 9900121: "/wpcoder/v1/attributes"} {
		for _, chain := range pathRules(t, id) {
			rules := directive.FindAllStringSubmatch(chain, -1)
			if len(rules) == 0 {
				t.Fatal("missing route match")
			}
			for path, want := range map[string]bool{
				"/blog/wp-json" + route:              true,
				"/wp-json" + route + "/more":         true,
				"/wp-json/shop/v1" + route:           false,
				"/wp-json" + route + "-help" + route: false,
				"/wp-json" + route + "-help":         false,
				// WordPress ends the route at a line break.
				"/wp-json" + route + "\n":                                true,
				"/wp-json" + route + "\n/other":                          true,
				"/wp-json" + strings.Replace(route, "/v1/", "/./v1/", 1): true,
			} {
				match := true
				for _, rule := range rules {
					match = match && regexp.MustCompile(rule[1]).MatchString(path)
				}
				if match != want {
					t.Errorf("%d path %s matched %v, want %v", id, path, match, want)
				}
			}
		}
		first := map[int]int{9900102: 9900152, 9900120: 9900155, 9900121: 9900158}[id]
		for _, helper := range []int{first, first + 1} {
			m := arg.FindStringSubmatch(commentPayloadChainByID(t, helper))
			if m == nil {
				t.Fatalf("missing route argument for helper %d", helper)
			}
			pattern := regexp.MustCompile(m[1])
			for _, end := range []string{"", "/", "\\", "\n", "\n/", "\x00"} {
				if !pattern.MatchString(route + end) {
					t.Errorf("%d misses the route followed by %q", helper, end)
				}
			}
			if pattern.MatchString(route + "-help") {
				t.Errorf("%d matches a longer endpoint name", helper)
			}
		}
	}
}
