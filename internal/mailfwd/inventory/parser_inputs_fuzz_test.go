package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"unicode/utf8"
)

func FuzzUAPIReplyError(f *testing.F) {
	f.Add([]byte(`{"result":{"status":1,"errors":null}}`), "no such forwarder a@site.example")
	f.Add([]byte(`{"result":{"status":0,"errors":["no"]}}`), "|/bin/sh -c 'x'\n")
	f.Add([]byte(`{"result":{"status":"1"}}`), "\xff")
	f.Add([]byte(`{"result":{"sta`), "")
	f.Add(bytes.Repeat([]byte("uapi: no such user\n"), 100), "x")
	f.Add([]byte{}, "x")
	f.Fuzz(func(t *testing.T, reply []byte, message string) {
		failed := errors.New("exit status 1")
		if uapiReplyError(reply, failed) == nil {
			t.Fatalf("a failed command passed with reply %q", reply)
		}
		err := uapiReplyError(reply, nil)
		if err == nil {
			var got struct{ Result struct{ Status int } }
			if json.Unmarshal(reply, &got) != nil || got.Result.Status != 1 {
				t.Fatalf("success from %q", reply)
			}
		}
		if !json.Valid(reply) && len(err.Error()) > 300 {
			t.Fatalf("%d bytes of an unreadable reply", len(err.Error()))
		}
		if !utf8.ValidString(message) {
			return
		}
		refused, jsonErr := json.Marshal(map[string]any{"result": map[string]any{"status": 0, "errors": []string{message}}})
		if jsonErr != nil {
			t.Fatal(jsonErr)
		}
		if err := uapiReplyError(refused, nil); err == nil || err.Error() != message {
			t.Fatalf("message %q came back as %v", message, err)
		}
	})
}
