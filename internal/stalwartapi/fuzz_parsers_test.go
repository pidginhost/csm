package stalwartapi

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func FuzzManagementReplies(f *testing.F) {
	f.Add(`{"list":[{"id":"a","roles":{"roleIds":{"b":true,"c":false}}}]}`)
	f.Add(`{"created":{"r":{"warnings":{}},"c":{"id":"a","score":1,"result":"ok","tags":{}},"k":{"id":"k"}}}`)
	f.Add(`{"notCreated":{"k":{"description":"failed"}}}`)
	f.Add(`{"list":null}`)
	f.Add("")
	f.Fuzz(func(t *testing.T, args string) {
		ctx := t.Context()
		client := func(method string) *Client {
			c := New("https://mail.example", testUser, testPassword)
			c.account = testAccount
			page := 0
			c.hc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				name, data := method, args
				if method == "x:MemoryLookupKey/get" {
					page++
					switch page {
					case 1:
						name, data = "x:MemoryLookupKey/query", `{"ids":["a"]}`
					case 2:
					default:
						name, data = "x:MemoryLookupKey/query", `{"ids":[]}`
					}
				}
				body := fmt.Sprintf(`{"methodResponses":[[%q,%s,"a"]]}`, name, data)
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})
			return c
		}
		if ids, err := client("x:Account/get").AccountRoleIDs(ctx, "a"); err != nil && ids != nil || !slices.IsSorted(ids) {
			t.Fatal("partial or unordered role IDs")
		}
		if keys, err := client("x:MemoryLookupKey/get").LookupKeys(ctx, "test"); err != nil && keys != nil || len(keys) > 1 || len(keys) == 1 && keys[0].ID != "a" {
			t.Fatal("unexpected lookup key")
		}
		var setting map[string]any
		if err := client("x:Http/get").getSingleton(ctx, "x:Http/get", &setting); err == nil && setting == nil {
			t.Fatal("missing settings")
		}
		if id, err := client("x:Role/set").create(ctx, "x:Role/set", map[string]any{}); (err == nil) != (id != "") {
			t.Fatal("missing creation ID or ID on failure")
		}
		if id, value, err := client("x:ApiKey/set").CreateAPIKey(ctx, "a", "test", []string{"192.0.2.1"}); (err != nil && (id != "" || value != "")) || (err == nil && (id == "" || value == "")) {
			t.Fatal("partial key result")
		}
		if warnings, err := client("x:Action/set").ReloadSettings(ctx); err != nil && warnings != nil || !slices.IsSorted(warnings) {
			t.Fatal("partial or unordered warnings")
		}
		if result, err := client("x:Action/set").ClassifySpam(ctx, SpamProbe{}); err != nil && (result.Tags != nil || result.Result != "") || !slices.IsSorted(result.Tags) {
			t.Fatal("partial or unordered classification")
		}
	})
}
