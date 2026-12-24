package emailspool

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func FuzzSpoolHeaderFile(f *testing.F) {
	const envelope = "id-H\nalice 1001 1001\n<a@site.example>\n0 0\n-local\n1\nb@shop.example\n\n"
	f.Add(envelope + "024F From: a@site.example\n")
	f.Add(envelope + "020* Subject: gone\n\tfold\n018  Subject: here\n\tfold\n")
	f.Add(envelope + "018  Subject: " + strings.Repeat("x", MaxSpoolHeaderBytes))
	f.Add("id-H\nalice\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, data string) {
		path := filepath.Join(t.TempDir(), "id-H")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ParseHeaders(path)
		// The scan and the daemon must judge a message by the same fields.
		want, wantErr := ParseHeadersReader(strings.NewReader(data))
		if (err == nil) != (wantErr == nil) || !reflect.DeepEqual(got, want) {
			t.Fatalf("file %+v, %v; reader %+v, %v", got, err, want, wantErr)
		}
		if err != nil {
			if !reflect.DeepEqual(got, Headers{}) {
				t.Fatalf("%+v with error %v", got, err)
			}
			return
		}
		for _, text := range append(got.Recipients, got.EnvelopeUser) {
			if text == "" || !strings.Contains(data, text) {
				t.Fatalf("%q is not in the file", text)
			}
		}
	})
}
