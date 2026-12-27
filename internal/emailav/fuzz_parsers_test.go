package emailav

import (
	"strings"
	"testing"
)

func FuzzClamdResponse(f *testing.F) {
	f.Add("stream: OK")
	f.Add("stream: Test FOUND")
	f.Add("stream: ERROR")
	f.Fuzz(func(t *testing.T, response string) {
		v, err := parseClamdResponse(response)
		if err != nil && (v.Infected || v.Signature != "") {
			t.Fatal("error retained a detection")
		}
		if v.Infected && (v.Severity != "critical" || !strings.Contains(response, v.Signature)) {
			t.Fatal("invalid detection")
		}
		v, err = parseClamdResponse("stream: " + response + " FOUND")
		if err != nil || !v.Infected || v.Signature != response {
			t.Fatal("lost signature")
		}
	})
}

func FuzzReleaseHeaderOffset(f *testing.F) {
	f.Add("id-H\nuser 1 1\n1 0\n\n020  Subject: released\n")
	f.Add("id-H\r\nuser 1 1\r\n\r\n")
	f.Add("id-H\nuser 1 1\n" + strings.Repeat("x", 4096) + "\n\n")
	f.Add("unframed")
	f.Fuzz(func(t *testing.T, data string) {
		got, err := messageHeaderOffset(strings.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		start := 0
		for i := 0; ; i++ {
			line, rest, ok := strings.Cut(data, "\n")
			if !ok {
				if got != 0 {
					t.Fatalf("no separator, got offset %d", got)
				}
				return
			}
			start += len(line) + 1
			if i >= 2 && (line == "" || line == "\r") {
				if int64(start) != got {
					t.Fatalf("offset %d, want %d", got, start)
				}
				return
			}
			data = rest
		}
	})
}
