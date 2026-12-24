package updatecheck

import (
	"net/http"
	"strings"
	"testing"
)

func TestReleaseReplyBoundaries(t *testing.T) {
	const prefix = `{"tag_name":"v1"}`
	atLimit := prefix + strings.Repeat(" ", 1<<20-len(prefix))
	for _, tc := range []struct{ body, want string }{
		{atLimit, "1"}, {atLimit + "x", ""}, {`{"tag_name":"v  "}`, ""}, {`{"tag_name":"v 1 "}`, "1"},
	} {
		got, err := fetchGitHubLatest(t.Context(), &http.Client{Transport: replyWith(tc.body)}, "https://releases.example/latest")
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%d bytes: got %q, want %q, err=%v", len(tc.body), got, tc.want, err)
		}
	}
}
