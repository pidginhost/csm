package attackcorpus

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func FuzzLoadManifest(f *testing.F) {
	for _, sample := range []Sample{maliciousSample(), controlSample()} {
		data, err := json.Marshal(sample)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{"kind":"control","kind":"malicious"}`))
	f.Add([]byte(`{"files":[{"path":"../outside","b64":"a.b64"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		root := t.TempDir()
		writeManifest(t, filepath.Join(root, "webshell", caseName), data)
		samples, err := Load(root, "private")
		if err != nil {
			if samples != nil {
				t.Fatal("Load returned a partial corpus on failure")
			}
			return
		}
		if len(samples) != 1 || samples[0].Name != caseName || samples[0].Category != "webshell" {
			t.Fatal("Load lost the sample or its identity")
		}
		if len(samples[0].Files) == 0 || len(samples[0].Expect) != 3 {
			t.Fatal("Load accepted an incomplete sample")
		}
		for _, file := range samples[0].Files {
			content, err := samples[0].Content(file)
			if err != nil || len(content) == 0 {
				t.Fatal("Load accepted an unreadable or empty sample file")
			}
		}
	})
}

func FuzzEventLineTime(f *testing.F) {
	f.Add("ordinary log text")
	f.Add(`[11/30/2026:03:00:00 +0000] "request"`)
	f.Fuzz(func(t *testing.T, tail string) {
		want := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
		for src, prefix := range map[Source]string{
			SecureLog:        "Nov 30 10:00:00 host ",
			MailLog:          "2026-11-30T12:00:00+02:00 host ",
			EximMainlog:      "2026-11-30 10:00:00 +0000 host ",
			CpanelSessionLog: "[2026-11-30 10:00:00] info ",
			CpanelAccessLog:  `192.0.2.1 - user [11/30/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 `,
		} {
			got, ok := lineTime(src, prefix+tail, 2026, time.UTC)
			// A second request boundary can make an access record ambiguous.
			if !ok && src == CpanelAccessLog {
				continue
			}
			if !ok || !got.Equal(want) {
				t.Fatalf("%s let message text change its timestamp", src)
			}
		}
	})
}
