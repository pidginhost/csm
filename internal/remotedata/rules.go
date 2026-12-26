package remotedata

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/yara"
)

// RuleFile, Rule and RegexPair hold what signatures.RuleFile reads from a
// rules file. A test in that package keeps the fields the same.
type RuleFile struct {
	Version int    `yaml:"version,omitempty" json:"version,omitempty"`
	Updated string `yaml:"updated,omitempty" json:"updated,omitempty"`
	Rules   []Rule `yaml:"rules,omitempty" json:"rules,omitempty"`
}

type Rule struct {
	Name                      string      `yaml:"name,omitempty" json:"name,omitempty"`
	Description               string      `yaml:"description,omitempty" json:"description,omitempty"`
	Severity                  string      `yaml:"severity,omitempty" json:"severity,omitempty"`
	Category                  string      `yaml:"category,omitempty" json:"category,omitempty"`
	FileTypes                 []string    `yaml:"file_types,omitempty" json:"file_types,omitempty"`
	Patterns                  []string    `yaml:"patterns,omitempty" json:"patterns,omitempty"`
	Regexes                   []string    `yaml:"regexes,omitempty" json:"regexes,omitempty"`
	RegexPairs                []RegexPair `yaml:"regex_pairs,omitempty" json:"regex_pairs,omitempty"`
	ExcludePatterns           []string    `yaml:"exclude_patterns,omitempty" json:"exclude_patterns,omitempty"`
	ExcludeRegexes            []string    `yaml:"exclude_regexes,omitempty" json:"exclude_regexes,omitempty"`
	MinMatch                  int         `yaml:"min_match,omitempty" json:"min_match,omitempty"`
	RequireRegex              bool        `yaml:"require_regex,omitempty" json:"require_regex,omitempty"`
	MaxFileBytes              int         `yaml:"max_file_bytes,omitempty" json:"max_file_bytes,omitempty"`
	MaxFileBytesExemptRegexes []string    `yaml:"max_file_bytes_exempt_regexes,omitempty" json:"max_file_bytes_exempt_regexes,omitempty"`
}

type RegexPair struct {
	First       string `yaml:"first,omitempty" json:"first,omitempty"`
	Second      string `yaml:"second,omitempty" json:"second,omitempty"`
	MaxDistance int    `yaml:"max_distance,omitempty" json:"max_distance,omitempty"`
}

type releaseReply struct {
	Tag string `json:"tag"`
}

// Rules reads a rules file whose signature the caller has checked. The caller
// compiles the rules.
func Rules(ctx context.Context, body io.Reader) (RuleFile, error) {
	var file RuleFile
	err := read(ctx, Request{Kind: KindRules}, body, func(reply []byte) error {
		if err := boundRuleReply(reply); err != nil {
			return err
		}
		file = RuleFile{}
		if err := decodeReply(reply, &file); err != nil {
			return err
		}
		return file.Validate()
	})
	if err != nil {
		return RuleFile{}, err
	}
	return file, nil
}

// The byte limit alone admits millions of empty objects or strings. Count
// tokens before allocating the Rule slices or building the loader's YAML tree.
func boundRuleReply(reply []byte) error {
	dec := jsontext.NewDecoder(bytes.NewBuffer(reply))
	remaining := MaxReplyBytes
	for n := 0; ; n++ {
		token, err := dec.ReadToken()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("invalid rule reply")
		}
		if n >= 1<<16 {
			return ErrTooLarge
		}
		// The loader's ASCII form uses YAML escapes for non-ASCII text.
		// Refuse a reply whose strings alone exceed the installed size
		// limit before allocating the expanded representation.
		if token.Kind() == '"' {
			for _, r := range token.String() {
				switch {
				case r < 0x7f:
					remaining--
				case r <= 0xffff:
					remaining -= 6
				default:
					remaining -= 10
				}
			}
			if remaining < 0 {
				return ErrTooLarge
			}
		}
	}
}

// Validate also runs on installed rules before comparing them. JSON would
// otherwise replace invalid bytes in a YAML binary scalar with U+FFFD.
func (f RuleFile) Validate() error {
	if len(f.Rules) == 0 {
		return errors.New("rules file contains no rules")
	}
	if f.Version < 0 || !utf8.ValidString(f.Updated) {
		return errors.New("invalid rules file header")
	}
	for _, r := range f.Rules {
		if r.MinMatch < 0 || r.MaxFileBytes < 0 {
			return errors.New("negative rule limit")
		}
		for _, fields := range [][]string{
			{r.Name, r.Description, r.Severity, r.Category},
			r.FileTypes, r.Patterns, r.Regexes, r.ExcludePatterns, r.ExcludeRegexes, r.MaxFileBytesExemptRegexes,
		} {
			for _, text := range fields {
				if !utf8.ValidString(text) {
					return errors.New("rules file holds bytes that are not text")
				}
			}
		}
		for _, pair := range r.RegexPairs {
			if pair.MaxDistance < 0 || !utf8.ValidString(pair.First) || !utf8.ValidString(pair.Second) {
				return errors.New("invalid regex pair")
			}
		}
	}
	return nil
}

func parseRules(_ Request, body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var file RuleFile
	if err = yaml.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if err = file.Validate(); err != nil {
		return nil, err
	}
	reply, err := json.Marshal(file)
	if err != nil {
		return nil, err
	}
	if err = boundRuleReply(reply); err != nil {
		return nil, err
	}
	return reply, nil
}

// ForgeRules unpacks asset from a YARA Forge archive whose signature the
// caller has checked, and leaves out the disabled rules. It returns the rule
// text and the number of rules in it. The caller compiles the text.
func ForgeRules(ctx context.Context, asset string, disabled []string, body io.Reader) (text []byte, count int, err error) {
	err = read(ctx, Request{Kind: KindForge, Asset: asset, Disabled: disabled}, body, func(reply []byte) error {
		head, rest, found := bytes.Cut(reply, []byte("\n"))
		if !found || len(head) > 8 {
			return errors.New("invalid rule count")
		}
		n, convErr := strconv.Atoi(string(head))
		if convErr != nil || n <= 0 || strconv.Itoa(n) != string(head) || n != countRules(rest, disabled...) {
			return errors.New("invalid rule count")
		}
		text, count = rest, n
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return text, count, nil
}

func parseForge(req Request, body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	text, err := forgeExtract(data, req.Asset)
	if err != nil {
		return nil, err
	}
	text = yara.StripRules(text, req.Disabled)
	count := countRules(text, req.Disabled...)
	if count == 0 {
		return nil, errors.New("no usable Forge rules")
	}
	return append(fmt.Appendf(nil, "%d\n", count), text...), nil
}

// forgeExtract caps the unpacked size: a small archive can hold a rule file
// far larger than any real one.
func forgeExtract(archive []byte, asset string) ([]byte, error) {
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("opening ZIP: %w", err)
	}
	for _, f := range reader.File {
		if f.Name != asset {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("opening %s in ZIP: %w", asset, err)
		}
		defer rc.Close()
		text, err := io.ReadAll(&boundedReader{r: rc, left: maxLargeReply})
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", asset, err)
		}
		return text, nil
	}
	return nil, fmt.Errorf("asset %s not found in ZIP", asset)
}

func countRules(text []byte, disabled ...string) int {
	// YARA-X takes a C string. It would compile only the prefix before a NUL.
	if !utf8.Valid(text) || bytes.IndexByte(text, 0) >= 0 {
		return 0
	}
	return yara.RuleCount(text, disabled...)
}

// ReleaseTag reads the tag from GitHub's description of a release.
func ReleaseTag(ctx context.Context, body io.Reader) (string, error) {
	r, err := readValue(ctx, Request{Kind: KindRelease}, body, func(r releaseReply) error {
		if r.Tag == "" || strings.TrimSpace(r.Tag) != r.Tag {
			return errors.New("release has no tag")
		}
		return checkTexts(r.Tag)
	})
	return r.Tag, err
}

func parseRelease(_ Request, body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var release struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(data, &release); err != nil {
		return nil, err
	}
	tag := strings.TrimSpace(release.TagName)
	if tag == "" {
		return nil, errors.New("release has no tag")
	}
	if err := checkTexts(tag); err != nil {
		return nil, err
	}
	return json.Marshal(releaseReply{Tag: tag})
}
