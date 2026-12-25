package main

import (
	"archive/tar"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/advisory"
)

// floors are about half of what the sources held in 2026-12. Below them an
// input was cut short, and publishing it would hide vulnerabilities.
var floors = map[string]int{advisory.NPM: 4000, advisory.Composer: 3500, advisory.WordPressPlugin: 12000}

const maxEntryBytes = 16 << 20

type builder struct {
	sources []advisory.Source
	records []advisory.Record
	dropped int
}

func newBuilder() *builder { return &builder{} }

// add keeps r unless a version in it cannot be published.
func (b *builder) add(r advisory.Record) {
	r.Title = cleanText(r.Title)
	r.Ranges = joinRanges(r.Ranges)
	if err := r.Validate(); err != nil {
		b.dropped++
		return
	}
	b.records = append(b.records, r)
}

func (b *builder) finish(now time.Time) (advisory.Feed, error) {
	counts := map[string]int{}
	for _, r := range b.records {
		counts[r.Ecosystem]++
	}
	for _, ecosystem := range slices.Sorted(maps.Keys(floors)) {
		if counts[ecosystem] < floors[ecosystem] {
			return advisory.Feed{}, fmt.Errorf("only %d %s advisories, expected at least %d", counts[ecosystem], ecosystem, floors[ecosystem])
		}
	}
	if b.dropped*50 > len(b.records) {
		return advisory.Feed{}, fmt.Errorf("%d of %d advisories are unusable; a source format may have changed", b.dropped, b.dropped+len(b.records))
	}
	return advisory.Feed{Generated: now, Sources: b.sources, Records: b.records}, nil
}

// joinRanges merges a range with the next when one ends where the other
// starts, as sources that list every release branch do.
func joinRanges(in []advisory.Range) []advisory.Range {
	var out []advisory.Range
	for _, r := range in {
		if n := len(out); n > 0 && out[n-1].To != "" && out[n-1].To == r.From && (out[n-1].ToInclusive || !r.FromExclusive) {
			out[n-1].To, out[n-1].ToInclusive = r.To, r.ToInclusive
			continue
		}
		out = append(out, r)
	}
	return out
}

func cleanText(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }), " ")
	if runes := []rune(s); len(runes) > 200 {
		s = string(runes[:197]) + "..."
	}
	return s
}

// eachFile calls visit with every regular file in a tar.gz that wanted names.
func eachFile(r io.Reader, wanted func(string) bool, visit func(name string, data []byte) error) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			// Read past tar padding to verify the gzip trailer, but never
			// decompress more than one entry's worth of padding.
			_, err = io.CopyN(io.Discard, zr, maxEntryBytes+1)
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err == nil {
				return errors.New("excessive padding after tar end marker")
			}
			return err
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || !wanted(h.Name) {
			continue
		}
		if h.Size > maxEntryBytes {
			return fmt.Errorf("%s is %d bytes", h.Name, h.Size)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		if err := visit(h.Name, data); err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
	}
}

type osvAdvisory struct {
	ID        string   `json:"id"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Database  struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
				Limit        string `json:"limit"`
			} `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
}

var osvEcosystems = map[string]string{"npm": advisory.NPM, "Packagist": advisory.Composer}

func (b *builder) addGitHub(r io.Reader) error {
	b.sources = append(b.sources, advisory.Source{Name: "GitHub Advisory Database", License: "CC-BY-4.0, https://creativecommons.org/licenses/by/4.0/",
		URL: "https://github.com/github/advisory-database", Notice: "Copyright GitHub, Inc. and contributors. Reduced to package names, version ranges, ratings and titles."})
	reviewed := func(name string) bool {
		return strings.Contains(name, "/advisories/github-reviewed/") && strings.HasSuffix(name, ".json")
	}
	before := len(b.records)
	err := eachFile(r, reviewed, func(_ string, data []byte) error {
		var a osvAdvisory
		if err := json.Unmarshal(data, &a); err != nil {
			return err
		}
		if a.Withdrawn != "" {
			return nil
		}
		cve := ""
		if i := slices.IndexFunc(a.Aliases, func(s string) bool { return strings.HasPrefix(s, "CVE-") }); i >= 0 {
			cve = a.Aliases[i]
		}
		severity := strings.ToLower(a.Database.Severity)
		if severity == "moderate" {
			severity = "medium"
		}
		// One advisory may list a package once per release branch.
		var order []string
		ranges := map[string][]advisory.Range{}
		for _, affected := range a.Affected {
			ecosystem, ok := osvEcosystems[affected.Package.Ecosystem]
			if !ok {
				continue
			}
			key := ecosystem + "\x00" + affected.Package.Name
			if _, seen := ranges[key]; !seen {
				order = append(order, key)
				ranges[key] = nil
			}
			var spans []advisory.Range
			for _, rg := range affected.Ranges {
				start := len(spans)
				for _, ev := range rg.Events {
					switch last := len(spans) - 1; {
					case ev.Introduced == "0":
						spans = append(spans, advisory.Range{})
					case ev.Introduced != "":
						spans = append(spans, advisory.Range{From: ev.Introduced})
					case last < start:
						return errors.New("version range has no start")
					case ev.Limit == "*":
						continue
					case ev.Limit != "":
						spans[last].To = ev.Limit
					case ev.Fixed != "":
						spans[last].To = ev.Fixed
					case ev.LastAffected != "":
						spans[last].To, spans[last].ToInclusive = ev.LastAffected, true
					default:
						return errors.New("unknown version event")
					}
				}
			}
			if len(spans) == 0 {
				for _, v := range affected.Versions {
					spans = append(spans, advisory.Range{From: v, To: v, ToInclusive: true})
				}
			}
			ranges[key] = append(ranges[key], spans...)
		}
		for _, key := range order {
			ecosystem, pkg, _ := strings.Cut(key, "\x00")
			b.add(advisory.Record{Ecosystem: ecosystem, Package: pkg, ID: a.ID, CVE: cve, Severity: severity,
				Title: a.Summary, URL: "https://github.com/advisories/" + a.ID, Ranges: ranges[key]})
		}
		return nil
	})
	if err == nil && len(b.records) == before {
		return errors.New("no reviewed package advisories")
	}
	return err
}

type friendsAdvisory struct {
	Title     string    `yaml:"title"`
	Link      string    `yaml:"link"`
	CVE       string    `yaml:"cve"`
	GHSA      string    `yaml:"ghsa"`
	Reference string    `yaml:"reference"`
	Branches  yaml.Node `yaml:"branches"`
}

func (b *builder) addFriendsOfPHP(r io.Reader) error {
	b.sources = append(b.sources, advisory.Source{Name: "FriendsOfPHP security advisories", License: "Unlicense, public domain",
		URL: "https://github.com/FriendsOfPHP/security-advisories"})
	known := map[string]bool{}
	for _, rec := range b.records {
		if rec.Ecosystem == advisory.Composer {
			for _, id := range []string{rec.ID, rec.CVE} {
				known[strings.ToLower(rec.Package+"|"+id)] = true
			}
		}
	}
	seen := false
	err := eachFile(r, func(name string) bool { return strings.HasSuffix(name, ".yaml") }, func(name string, data []byte) error {
		var a friendsAdvisory
		if err := yaml.Unmarshal(data, &a); err != nil {
			return err
		}
		pkg, ok := strings.CutPrefix(a.Reference, "composer://")
		if !ok {
			return nil
		}
		seen = true
		for _, id := range []string{a.GHSA, a.CVE} {
			if id != "" && known[strings.ToLower(pkg+"|"+id)] {
				return nil
			}
		}
		rec := advisory.Record{Ecosystem: advisory.Composer, Package: pkg, CVE: a.CVE, Title: a.Title}
		rec.ID = cmp.Or(a.GHSA, a.CVE, "FriendsOfPHP "+strings.TrimSuffix(name[strings.LastIndex(name, "/")+1:], ".yaml"))
		if strings.HasPrefix(a.Link, "https://") {
			rec.URL = a.Link
		}
		// A mapping node keeps the branches in file order.
		for i := 1; i < len(a.Branches.Content); i += 2 {
			var branch struct {
				Versions []string `yaml:"versions"`
			}
			if err := a.Branches.Content[i].Decode(&branch); err != nil {
				return err
			}
			if len(branch.Versions) == 0 {
				return errors.New("branch has no constraints")
			}
			var span advisory.Range
			for _, c := range branch.Versions {
				c = strings.ReplaceAll(c, " ", "")
				switch {
				case strings.HasPrefix(c, ">="):
					span.From = c[2:]
				case strings.HasPrefix(c, "<="):
					span.To, span.ToInclusive = c[2:], true
				case strings.HasPrefix(c, ">"):
					span.From, span.FromExclusive = c[1:], true
				case strings.HasPrefix(c, "<"):
					span.To = c[1:]
				default:
					return fmt.Errorf("unknown version constraint %q", c)
				}
			}
			rec.Ranges = append(rec.Ranges, span)
		}
		b.add(rec)
		return nil
	})
	if err == nil && !seen {
		return errors.New("no Composer advisories")
	}
	return err
}

type wordfenceAdvisory struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	Informational bool   `json:"informational"`
	CVE           string `json:"cve"`
	CVSS          *struct {
		Rating string `json:"rating"`
	} `json:"cvss"`
	Software []struct {
		Type     string `json:"type"`
		Slug     string `json:"slug"`
		Affected map[string]struct {
			From          string `json:"from_version"`
			FromInclusive bool   `json:"from_inclusive"`
			To            string `json:"to_version"`
			ToInclusive   bool   `json:"to_inclusive"`
		} `json:"affected_versions"`
	} `json:"software"`
	Copyrights map[string]json.RawMessage `json:"copyrights"`
}

func (b *builder) addWordfence(r io.Reader) error {
	var feed map[string]wordfenceAdvisory
	dec := json.NewDecoder(r)
	if err := dec.Decode(&feed); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return errors.New("trailing Wordfence data")
	}
	notices := map[string]advisory.Source{}
	any := func(v string) string {
		if v == "*" {
			return ""
		}
		return v
	}
	for _, key := range slices.Sorted(maps.Keys(feed)) {
		a := feed[key]
		for holder, name := range map[string]string{"defiant": "Wordfence Intelligence", "mitre": "CVE List (via Wordfence Intelligence)"} {
			var c struct {
				Notice     string `json:"notice"`
				License    string `json:"license"`
				LicenseURL string `json:"license_url"`
			}
			if raw, ok := a.Copyrights[holder]; ok && json.Unmarshal(raw, &c) == nil && c.Notice != "" && c.License != "" {
				notices[holder] = advisory.Source{Name: name, License: strings.Join(strings.Fields(c.License), " "), URL: c.LicenseURL, Notice: c.Notice}
			}
		}
		if a.Informational {
			continue
		}
		severity := ""
		if a.CVSS != nil && !strings.EqualFold(a.CVSS.Rating, "none") {
			severity = strings.ToLower(a.CVSS.Rating)
		}
		for _, s := range a.Software {
			if s.Type != "plugin" {
				continue
			}
			rec := advisory.Record{Ecosystem: advisory.WordPressPlugin, Package: s.Slug, ID: a.ID, CVE: a.CVE, Severity: severity, Title: a.Title,
				URL: "https://www.wordfence.com/threat-intel/vulnerabilities/id/" + a.ID}
			for _, span := range slices.Sorted(maps.Keys(s.Affected)) {
				v := s.Affected[span]
				if v.From == "" || v.To == "" {
					return fmt.Errorf("missing version bound for %s", a.ID)
				}
				rg := advisory.Range{From: any(v.From), To: any(v.To)}
				rg.FromExclusive = rg.From != "" && !v.FromInclusive
				rg.ToInclusive = rg.To != "" && v.ToInclusive
				rec.Ranges = append(rec.Ranges, rg)
			}
			b.add(rec)
		}
	}
	if notices["defiant"].Name == "" || notices["mitre"].Name == "" {
		return errors.New("no copyright notice in the data, and every copy must carry it")
	}
	b.sources = append(b.sources, notices["defiant"], notices["mitre"])
	return nil
}
