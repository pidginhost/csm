package stalwartapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func FuzzAccountReplies(f *testing.F) {
	const get = "x:Account/get"
	reply := func(tb testing.TB, name string, args any) []byte {
		data, err := json.Marshal(map[string]any{"methodResponses": []any{[]any{name, args, "a"}}})
		if err != nil {
			tb.Fatal(err)
		}
		return data
	}
	account := func(text string) any {
		return map[string]any{"list": []any{map[string]any{
			"id": "b", "name": text, "emailAddress": text,
			"permissions": map[string]any{"@type": "Merge", "disabledPermissions": map[string]bool{"authenticate": true}},
			"aliases":     map[string]any{"0": map[string]any{"name": text, "domainId": "c"}},
			"credentials": map[string]any{"0": map[string]any{"@type": text, "secret": "x"}, "1": map[string]any{"@type": "Password"}},
		}}}
	}
	valid := reply(f, get, account("alice"))
	f.Add(valid, "alice")
	f.Add(valid[:len(valid)-6], "a\"b\\")
	f.Add(reply(f, "error", map[string]any{"type": "forbidden", "description": "login " + testPassword}), "\x00")
	f.Add(reply(f, testPassword, account("x")), "Admin")
	f.Add(reply(f, get, map[string]any{"list": nil}), "")
	f.Add([]byte(`{"methodResponses":[["x:Account/get",{"list":[{"id":"b","credentials":{"0":null}}]}]]}`), "")
	f.Add([]byte{}, "")
	f.Fuzz(func(t *testing.T, body []byte, text string) {
		ctx := context.Background()
		client := func(body []byte) *Client {
			c := New("https://mail.example", testUser, testPassword)
			c.hc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				data := body
				if r.Method == http.MethodGet {
					data = []byte(`{"primaryAccounts":{"urn:stalwart:jmap":"` + testAccount + `"}}`)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(data)), Request: r}, nil
			})
			return c
		}
		// An error reaches the log, and the reply may repeat the login.
		requireFailure := func(err error, empty bool) {
			t.Helper()
			if !empty || strings.Contains(err.Error(), testPassword) {
				t.Fatalf("result with error, or a login in it: %v", err)
			}
		}
		c := client(body)
		if out, err := c.call(ctx, get, map[string]any{"ids": []string{"b"}}); err != nil {
			requireFailure(err, out == nil)
		} else if !json.Valid(out) || !bytes.Contains(body, out) {
			t.Fatalf("arguments %q from %q", out, body)
		}
		if list, err := c.rawAccounts(ctx, []string{"b"}); err != nil {
			requireFailure(err, list == nil)
		} else if list == nil {
			t.Fatal("no account list and no error")
		}
		if types, err := c.AccountCredentialTypes(ctx, "b"); err != nil {
			requireFailure(err, types == nil)
		} else if !slices.IsSorted(types) {
			t.Fatalf("credential types %q", types)
		}

		text = strings.ToValidUTF8(text, "?")
		c = client(reply(t, get, account(text)))
		list, err := c.rawAccounts(ctx, []string{"b"})
		if err != nil || len(list) != 1 || list[0].Name != text || list[0].Email != text || list[0].Aliases["0"].Name != text {
			t.Fatalf("account %+v, want %q: %v", list, text, err)
		}
		if a := list[0].account(); a.Admin || !a.SignInDisabled || a.Inherit {
			t.Fatalf("name %q gave account %+v", text, a)
		}
		types, err := c.AccountCredentialTypes(ctx, "b")
		if want := slices.Sorted(slices.Values([]string{text, "Password"})); err != nil || !slices.Equal(types, want) {
			t.Fatalf("credential types %q, want %q: %v", types, want, err)
		}
	})
}
