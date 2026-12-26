package remotedata

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const scoredEntryJSON = `{"ip":"192.0.2.1","score":80,"classes":["bruteforce","spam"],"last_seen":"2026-01-02T03:04:05Z"}`

func forgeZip(tb testing.TB, name string, content []byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		tb.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

func TestScoredList(t *testing.T) {
	use(t, InProcess{})
	entry := ScoredEntry{IP: "192.0.2.1", Score: 80, Classes: []string{"bruteforce", "spam"}, LastSeen: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	for body, want := range map[string]ScoredList{
		`{"version":7,"entries":[` + scoredEntryJSON + `]}`: {Version: 7, Entries: []ScoredEntry{entry}},
		`{"from_version":7,"to_version":8,"added":[` + scoredEntryJSON + `],"removed":["192.0.2.2"],"changed":[` + scoredEntryJSON + `]}`: {
			FromVersion: 7, ToVersion: 8, Added: []ScoredEntry{entry}, Removed: []string{"192.0.2.2"}, Changed: []ScoredEntry{entry},
		},
	} {
		if got, err := ReadScoredList(t.Context(), strings.NewReader(body)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %+v, %v, want %+v", body, got, err, want)
		}
	}
	// What cannot travel as one record per line is refused, never altered.
	for _, body := range []string{
		`{"version":7,"entries":[{"ip":"192.0.2.1 80","score":1,"classes":["spam"],"last_seen":"2026-01-02T03:04:05Z"}]}`,
		`{"version":7,"entries":[{"ip":"192.0.2.1\n= 192.0.2.9","score":1,"classes":["spam"],"last_seen":"2026-01-02T03:04:05Z"}]}`,
		`{"version":7,"entries":[{"ip":"192.0.2.1","score":1,"classes":["spam,bruteforce"],"last_seen":"2026-01-02T03:04:05Z"}]}`,
		`{"version":7,"entries":[{"ip":"192.0.2.1","score":1,"classes":[],"last_seen":"2026-01-02T03:04:05Z"}]}`,
		`{"version":7,"entries":[{"score":1,"classes":["spam"],"last_seen":"2026-01-02T03:04:05Z"}]}`,
		`{"from_version":7,"to_version":8,"removed":[""]}`,
		`{"version":7,"entries":[],"entries":[]}`,
		`{"version":7,"entries":[]}{}`,
		`{"version":7,"entries":[{"ip":"192.0.2.1","score":1,"classes":["a","b","c","d","e","f"],"last_seen":"2026-01-02T03:04:05Z"}]}`,
		`{"version":-1}`,
		`{"version":7`,
	} {
		if got, err := ReadScoredList(t.Context(), strings.NewReader(body)); !errors.Is(err, ErrRefused) || !reflect.DeepEqual(got, ScoredList{}) {
			t.Errorf("%s = %+v, %v, want ErrRefused", body, got, err)
		}
	}
}

func TestRules(t *testing.T) {
	use(t, InProcess{})
	got, err := Rules(t.Context(), strings.NewReader("version: 3\nupdated: 2026-01-02\nrules:\n  - &a\n    name: 12\n    patterns: [\"<?php\", yes]\n    regex_pairs: [{first: a, second: b, max_distance: 5}]\n    min_match: 2\n    later_field: 1\n  - {<<: *a, name: b}\n"))
	first := Rule{Name: "12", Patterns: []string{"<?php", "yes"}, RegexPairs: []RegexPair{{First: "a", Second: "b", MaxDistance: 5}}, MinMatch: 2}
	second := first
	second.Name = "b"
	if want := (RuleFile{Version: 3, Updated: "2026-01-02", Rules: []Rule{first, second}}); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("rules = %+v, %v, want %+v", got, err, want)
	}
	for name, body := range map[string]string{
		"no rules":    "version: 3\n",
		"cut":         "rules:\n  - name: \"a\n",
		"not text":    "rules:\n  - name: a\n    patterns: [!!binary /w==]\n",
		"wrong shape": "rules: 7\n",
	} {
		if got, err = Rules(t.Context(), strings.NewReader(body)); !errors.Is(err, ErrRefused) || !reflect.DeepEqual(got, RuleFile{}) {
			t.Errorf("%s: %+v, %v, want ErrRefused", name, got, err)
		}
	}
	// The rules CSM ships are the realistic case.
	shipped, err := os.ReadFile("../../configs/malware.yml")
	if err != nil {
		t.Fatal(err)
	}
	if got, err = Rules(t.Context(), bytes.NewReader(shipped)); err != nil || len(got.Rules) < 50 {
		t.Errorf("shipped rules = %d, %v", len(got.Rules), err)
	}
}

// A dense diff can contain millions of addresses. Check each record as
// it arrives, before allocating space for the rest of the array.
func TestScoredListRejectsInvalidRecordBeforeReadingTail(t *testing.T) {
	tail := errors.New("read past invalid record")
	for _, prefix := range []string{
		`{"from_version":1,"to_version":2,"added":[],"removed":["192.0.2.1","192.0.2.1",`,
		`{"version":7,"entries":[` + scoredEntryJSON + "," + scoredEntryJSON + ",",
	} {
		body := io.MultiReader(strings.NewReader(prefix), iotest.ErrReader(tail))
		if reply, err := Parse(Request{Kind: KindScoredList}, body); err == nil || errors.Is(err, tail) || reply != nil {
			t.Fatalf("invalid record returned %d bytes, %v", len(reply), err)
		}
	}
}

func TestForgeRules(t *testing.T) {
	use(t, InProcess{})
	const asset = "packages/core/yara-rules-core.yar"
	archive := forgeZip(t, asset, []byte("rule keep { condition: true }\nrule drop { condition: true }\nprivate rule helper { condition: true }\n"))
	text, count, err := ForgeRules(t.Context(), asset, []string{"DROP"}, bytes.NewReader(archive))
	if err != nil || count != 2 || string(text) != "rule keep { condition: true }\n\nprivate rule helper { condition: true }\n" {
		t.Errorf("rules = %q, %d, %v", text, count, err)
	}
	bomb := forgeZip(t, asset, bytes.Repeat([]byte("A"), int(MaxReply(KindForge))))
	for name, body := range map[string][]byte{"other asset": forgeZip(t, "x", nil), "cut": archive[:len(archive)-8], "bomb": bomb} {
		if text, count, err := ForgeRules(t.Context(), asset, nil, bytes.NewReader(body)); !errors.Is(err, ErrRefused) || text != nil || count != 0 {
			t.Errorf("%s: %d bytes, %d rules, %v, want ErrRefused", name, len(text), count, err)
		}
	}
}

func TestReleaseTag(t *testing.T) {
	use(t, InProcess{})
	if tag, err := ReleaseTag(t.Context(), strings.NewReader(`{"tag_name":" 20260705\n","name":"x"}`)); err != nil || tag != "20260705" {
		t.Errorf("tag = %q, %v", tag, err)
	}
	for _, body := range []string{`{}`, `{"tag_name":"v1"}{}`, `{"tag_name":"a\u0000b"}`, `[`} {
		if tag, err := ReleaseTag(t.Context(), strings.NewReader(body)); !errors.Is(err, ErrRefused) || tag != "" {
			t.Errorf("%s = %q, %v, want ErrRefused", body, tag, err)
		}
	}
}

// A lying worker is caught by accept, which kills it.
func TestLyingSignedContentReplyIsRejected(t *testing.T) {
	forge := func(r io.Reader) error { _, _, err := ForgeRules(context.Background(), "x", nil, r); return err }
	list, rules, tag := replies[KindScoredList], replies[KindRules], replies[KindRelease]
	for name, tc := range map[string]struct {
		read  func(io.Reader) error
		reply string
	}{
		"list empty":          {list, ""},
		"list without header": {list, "= 192.0.2.1 1 2026-01-02T03:04:05Z spam\n"},
		"list last line cut":  {list, "7 0 0\n- 192.0.2.1"},
		"list unknown op":     {list, "7 0 0\n* 192.0.2.1\n"},
		"list extra field":    {list, "7 0 0\n- 192.0.2.1 x\n"},
		"list bad score":      {list, "7 0 0\n= 192.0.2.1 x 2026-01-02T03:04:05Z spam\n"},
		"list bad time":       {list, "7 0 0\n= 192.0.2.1 1 now spam\n"},
		"rules none":          {rules, `{"version":1}`},
		"rules unknown field": {rules, `{"rules":[{"name":"a","more":1}]}`},
		"forge no count":      {forge, "rule a {}\n"},
		"forge bad count":     {forge, "01\nrule a {}\n"},
		"forge negative":      {forge, "-1\nrule a {}\n"},
		"forge count too big": {forge, "9\nrule a {}\n"},
		"tag control":         {tag, `{"tag":"a\u001bb"}`},
		"tag empty":           {tag, `{"tag":""}`},
	} {
		r := &fixedReader{reply: tc.reply}
		use(t, r)
		if err := tc.read(strings.NewReader("")); err == nil || r.accepted == nil {
			t.Errorf("%s: %q was accepted", name, tc.reply)
		}
	}
}

func TestBoundedSignedRecords(t *testing.T) {
	for name, tc := range map[string]struct {
		kind  Kind
		reply string
	}{
		"oversized field":        {KindScoredList, "7 0 0\n= 192.0.2.1 80 2026-01-02T03:04:05Z " + strings.Repeat(",", 1024) + "\n"},
		"empty removal":          {KindScoredList, "0 1 2\n- \n"},
		"invalid removal":        {KindScoredList, "0 1 2\n- x\n"},
		"repeated removal":       {KindScoredList, "0 1 2\n- 192.0.2.1\n- 192.0.2.1\n"},
		"many classes":           {KindScoredList, "7 0 0\n= 192.0.2.1 80 2026-01-02T03:04:05Z a,b,c,d,e,f\n"},
		"padded version":         {KindScoredList, "07 0 0\n"},
		"padded score":           {KindScoredList, "7 0 0\n= 192.0.2.1 080 2026-01-02T03:04:05Z spam\n"},
		"truncated fraction":     {KindScoredList, "7 0 0\n= 192.0.2.1 80 2026-01-02T03:04:05.0000000001Z spam\n"},
		"many small rules":       {KindRules, `{"rules":[` + strings.Repeat("{},", 65536) + `{}]}`},
		"many small patterns":    {KindRules, `{"rules":[{"patterns":[` + strings.Repeat(`"",`, 131072) + `""]}]}`},
		"negative match count":   {KindRules, `{"rules":[{"min_match":-1}]}`},
		"forge empty":            {KindForge, "1\n"},
		"forge zero":             {KindForge, "0\nrule a { condition: true }\n"},
		"forge no rules":         {KindForge, "0\n"},
		"forge wrong count":      {KindForge, "2\nrule a { condition: true }\n"},
		"forge nul":              {KindForge, "1\nrule a { condition: true }\x00tail\n"},
		"forge invalid text":     {KindForge, "1\nrule a { condition: true }\n// \xff\n"},
		"forge disabled":         {KindForge, "2\nrule keep { condition: true } private rule B { condition: true }"},
		"forge include":          {KindForge, "1\ninclude \"other.yar\"\nrule keep { condition: true }"},
		"forge trailing include": {KindForge, "1\nrule keep { condition: true } include /* comment */ \"other.yar\""},
		"tag space":              {KindRelease, `{"tag":" v2 "}`},
	} {
		t.Run(name, func(t *testing.T) {
			r := &fixedReader{reply: tc.reply}
			use(t, r)
			if err := replies[tc.kind](strings.NewReader("")); err == nil || r.accepted == nil {
				t.Fatal("accepted invalid worker reply")
			}
		})
	}
}

func TestRuleReplyBoundsEscapedTextBeforeInstallation(t *testing.T) {
	// Each character fits in two bytes on the wire and takes six in the
	// installed file. Individually the two fields fit, together they do not.
	field := strings.Repeat("\u00e9", int(MaxReply(KindRules))/12+1)
	reply := []byte(`{"rules":[{"name":"` + field + `","description":"` + field + `"}]}`)
	if int64(len(reply)) >= MaxReply(KindRules) || !errors.Is(boundRuleReply(reply), ErrTooLarge) {
		t.Fatal("oversized escaped text passed the worker reply check")
	}
}

func TestForgeCountsDeclarations(t *testing.T) {
	use(t, InProcess{})
	const source = "/* include\nrule comment\n*/\nglobal rule a { meta: note = \"include\" condition: true } rule b { condition: true }"
	text, count, err := ForgeRules(t.Context(), "rules.yar", nil, bytes.NewReader(forgeZip(t, "rules.yar", []byte(source))))
	if err != nil || count != 2 || string(text) != source {
		t.Fatalf("got %d rules, %q, %v", count, text, err)
	}
}
