package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
)

func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

const reviewed = "advisory-database-main/advisories/github-reviewed/2026/01/"

func TestGitHubAdvisories(t *testing.T) {
	data := tarball(t, map[string]string{
		reviewed + "a.json": `{"id":"GHSA-a","aliases":["PYSEC-1","CVE-2026-0001"],"summary":"Bad\nthing","database_specific":{"severity":"MODERATE"},"affected":[
			{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]},
			{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0.0"},{"last_affected":"2.0.3"}]}]},
			{"package":{"ecosystem":"Packagist","name":"Vendor/Pkg"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
			{"package":{"ecosystem":"npm","name":"exact"},"versions":["1.2.3"]},
			{"package":{"ecosystem":"PyPI","name":"other"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
		reviewed + "gone.json": `{"id":"GHSA-gone","withdrawn":"2026-01-02T00:00:00Z","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"x"},"ranges":[{"events":[{"introduced":"0"}]}]}]}`,
		strings.Replace(reviewed, "github-reviewed", "unreviewed", 1) + "u.json": `{"id":"GHSA-u"}`,
	})
	b := newBuilder()
	if err := b.addGitHub(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	const link = "https://github.com/advisories/GHSA-a"
	want := []advisory.Record{
		{Ecosystem: "npm", Package: "left-pad", ID: "GHSA-a", CVE: "CVE-2026-0001", Severity: "medium", Title: "Bad thing", URL: link, Ranges: []advisory.Range{{To: "1.0.0"}, {From: "2.0.0", To: "2.0.3", ToInclusive: true}}},
		{Ecosystem: "composer", Package: "Vendor/Pkg", ID: "GHSA-a", CVE: "CVE-2026-0001", Severity: "medium", Title: "Bad thing", URL: link, Ranges: []advisory.Range{{}}},
		{Ecosystem: "npm", Package: "exact", ID: "GHSA-a", CVE: "CVE-2026-0001", Severity: "medium", Title: "Bad thing", URL: link, Ranges: []advisory.Range{{From: "1.2.3", To: "1.2.3", ToInclusive: true}}},
	}
	if !reflect.DeepEqual(b.records, want) {
		t.Errorf("records:\n got %+v\nwant %+v", b.records, want)
	}
}

func TestFriendsOfPHPAdvisories(t *testing.T) {
	data := tarball(t, map[string]string{
		"r/vendor/pkg/CVE-2026-0002.yaml": "title: Bug\nlink: https://example.test/x\ncve: CVE-2026-0002\nreference: composer://vendor/pkg\nbranches:\n  1.x:\n    time: ~\n    versions: ['>=1.0.0', '<1.1.0']\n  2.x:\n    time: 2026-01-01 00:00:00\n    versions: ['>=1.1.0', '<1.4.51']\n  3.x:\n    versions: ['>3.0', '<=3.2']\n",
		"r/vendor/pkg/known.yaml":         "title: Known\nlink: http://example.test/x\nghsa: GHSA-known\nreference: composer://vendor/pkg\nbranches:\n  1.x:\n    versions: ['<1.1.0']\n",
		"r/.github/workflows/x.yaml":      "on: push\n",
	})
	b := newBuilder()
	b.records = []advisory.Record{{Ecosystem: "composer", Package: "Vendor/Pkg", ID: "GHSA-known"}}
	if err := b.addFriendsOfPHP(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	want := advisory.Record{Ecosystem: "composer", Package: "vendor/pkg", ID: "CVE-2026-0002", CVE: "CVE-2026-0002", Title: "Bug", URL: "https://example.test/x",
		Ranges: []advisory.Range{{From: "1.0.0", To: "1.4.51"}, {From: "3.0", FromExclusive: true, To: "3.2", ToInclusive: true}}}
	if len(b.records) != 2 || !reflect.DeepEqual(b.records[1], want) {
		t.Errorf("records:\n got %+v\nwant %+v", b.records[1:], want)
	}
	if b.dropped != 0 {
		t.Errorf("dropped %d", b.dropped)
	}
}

const wordfenceFeed = `{
 "u1":{"id":"u1","title":"Shop <= 1.5 - SQL Injection","software":[
   {"type":"plugin","name":"Shop","slug":"shop","affected_versions":{"* - 1.5":{"from_version":"*","from_inclusive":true,"to_version":"1.5","to_inclusive":true}},"patched":true,"patched_versions":["1.6"]},
   {"type":"theme","name":"T","slug":"t","affected_versions":{"*":{"from_version":"*","from_inclusive":true,"to_version":"*","to_inclusive":true}},"patched":false,"patched_versions":[]}],
  "informational":false,"references":["https://plugins.example.test/x","https://www.wordfence.com/threat-intel/vulnerabilities/id/u1?source=api-prod"],"cve":"CVE-2026-0003","cvss":{"vector":"v","score":9.8,"rating":"Critical"},
  "copyrights":{"message":"m","defiant":{"notice":"Copyright 2012-2026 Defiant Inc.","license":"Defiant license text","license_url":"https://www.wordfence.com/terms/"},"mitre":{"notice":"Copyright 1999-2026 The MITRE Corporation","license":"MITRE license text","license_url":"https://www.cve.org/Legal/TermsOfUse"}}},
 "u2":{"id":"u2","title":"Closed","software":[{"type":"plugin","name":"C","slug":"closed","affected_versions":{"*":{"from_version":"*","from_inclusive":true,"to_version":"*","to_inclusive":true}},"patched":false,"patched_versions":[]}],"informational":false,"references":[],"cve":null,"cvss":null,"copyrights":{}},
 "u3":{"id":"u3","title":"Info","software":[{"type":"plugin","name":"C","slug":"closed","affected_versions":{},"patched":false,"patched_versions":[]}],"informational":true,"references":[]}
}`

func TestWordfenceAdvisories(t *testing.T) {
	b := newBuilder()
	if err := b.addWordfence(strings.NewReader(wordfenceFeed)); err != nil {
		t.Fatal(err)
	}
	want := []advisory.Record{
		{Ecosystem: "wordpress-plugin", Package: "shop", ID: "u1", CVE: "CVE-2026-0003", Severity: "critical", Title: "Shop <= 1.5 - SQL Injection",
			URL: "https://www.wordfence.com/threat-intel/vulnerabilities/id/u1", Ranges: []advisory.Range{{To: "1.5", ToInclusive: true}}},
		{Ecosystem: "wordpress-plugin", Package: "closed", ID: "u2", Title: "Closed", URL: "https://www.wordfence.com/threat-intel/vulnerabilities/id/u2", Ranges: []advisory.Range{{}}},
	}
	if !reflect.DeepEqual(b.records, want) {
		t.Errorf("records:\n got %+v\nwant %+v", b.records, want)
	}
	// The terms ask every copy to carry both notices and licences.
	wantSources := []advisory.Source{
		{Name: "Wordfence Intelligence", License: "Defiant license text", URL: "https://www.wordfence.com/terms/", Notice: "Copyright 2012-2026 Defiant Inc."},
		{Name: "CVE List (via Wordfence Intelligence)", License: "MITRE license text", URL: "https://www.cve.org/Legal/TermsOfUse", Notice: "Copyright 1999-2026 The MITRE Corporation"},
	}
	if !reflect.DeepEqual(b.sources, wantSources) {
		t.Errorf("sources = %+v", b.sources)
	}

	noNotice := strings.ReplaceAll(wordfenceFeed, `"notice":"Copyright 2012-2026 Defiant Inc.",`, "")
	if err := newBuilder().addWordfence(strings.NewReader(noNotice)); err == nil {
		t.Error("accepted data without its copyright notice")
	}
}

func TestFinishRefusesShrunkenOrDamagedInput(t *testing.T) {
	fill := func(b *builder, ecosystem string, n int) {
		for range n {
			b.add(advisory.Record{Ecosystem: ecosystem, Package: "p", ID: "x", Ranges: []advisory.Range{{To: "1"}}})
		}
	}
	full := func() *builder {
		b := newBuilder()
		b.sources = []advisory.Source{{Name: "a", License: "b"}}
		for ecosystem, n := range floors {
			fill(b, ecosystem, n)
		}
		return b
	}
	if _, err := full().finish(time.Now()); err != nil {
		t.Fatalf("complete input: %v", err)
	}
	short := newBuilder()
	short.sources = []advisory.Source{{Name: "a", License: "b"}}
	fill(short, advisory.NPM, floors[advisory.NPM])
	if _, err := short.finish(time.Now()); err == nil {
		t.Error("published a feed without two ecosystems")
	}
	damaged := full()
	for range len(damaged.records) / 10 {
		damaged.add(advisory.Record{Ecosystem: advisory.NPM, Package: "p", ID: "x", Ranges: []advisory.Range{{To: "not a version"}}})
	}
	if _, err := damaged.finish(time.Now()); err == nil {
		t.Error("published although a tenth of the input was unusable")
	}
}

func TestWriteFeedLayout(t *testing.T) {
	dir := t.TempDir()
	built := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)
	feed := advisory.Feed{Generated: built, Sources: []advisory.Source{{Name: "a", License: "b"}},
		Records: []advisory.Record{{Ecosystem: "npm", Package: "p", ID: "x", Ranges: []advisory.Range{{}}}}}
	if err := writeFeed(dir, feed); err != nil {
		t.Fatal(err)
	}
	latest, err := os.ReadFile(filepath.Join(dir, "latest"))
	if err != nil || string(latest) != "20261225T040000Z\n" {
		t.Fatalf("latest = %q, %v", latest, err)
	}
	f, err := os.Open(filepath.Join(dir, "20261225T040000Z", "advisories.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got, err := advisory.ParseFeed(f); err != nil || len(got.Records) != 1 {
		t.Errorf("published feed = %+v, %v", got, err)
	}
}

func TestRejectDamagedSources(t *testing.T) {
	archive := tarball(t, map[string]string{reviewed + "a.json": `{"id":"GHSA-1","affected":[{"package":{"ecosystem":"npm","name":"dep"},"versions":["1.0.0"]}]}`})
	if err := newBuilder().addGitHub(bytes.NewReader(archive)); err != nil {
		t.Fatalf("intact archive: %v", err)
	}
	for _, data := range [][]byte{archive[:len(archive)-1], tarball(t, nil)} {
		if err := newBuilder().addGitHub(bytes.NewReader(data)); err == nil {
			t.Error("accepted short GitHub archive")
		}
	}
	if err := newBuilder().addFriendsOfPHP(bytes.NewReader(tarball(t, nil))); err == nil {
		t.Error("accepted empty FriendsOfPHP source")
	}
	for _, bad := range []string{wordfenceFeed + "{}", strings.Replace(wordfenceFeed, `"to_version":"1.5",`, "", 1), strings.Replace(wordfenceFeed, `"mitre":`, `"missing":`, 1)} {
		if err := newBuilder().addWordfence(strings.NewReader(bad)); err == nil {
			t.Error("accepted incomplete or trailing Wordfence data")
		}
	}
}

func TestGitHubRangeLimit(t *testing.T) {
	body := `{"id":"GHSA-a","affected":[{"package":{"ecosystem":"npm","name":"dep"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1"},{"limit":"2"}]}]}]}`
	b := newBuilder()
	if err := b.addGitHub(bytes.NewReader(tarball(t, map[string]string{reviewed + "a.json": body}))); err != nil {
		t.Fatal(err)
	}
	if len(b.records) != 1 || !reflect.DeepEqual(b.records[0].Ranges, []advisory.Range{{From: "1", To: "2"}}) {
		t.Fatalf("limit lost: %+v", b.records)
	}
}

func TestRejectExcessiveArchivePadding(t *testing.T) {
	var archive bytes.Buffer
	zw := gzip.NewWriter(&archive)
	if err := tar.NewWriter(zw).Close(); err != nil {
		t.Fatal(err)
	}
	padding := make([]byte, 4096)
	for i := 0; i <= maxEntryBytes; i += len(padding) {
		if _, err := zw.Write(padding); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := eachFile(&archive, func(string) bool { return false }, nil); err == nil {
		t.Error("accepted excessive padding after the tar end marker")
	}
}
