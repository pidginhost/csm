package remotedata

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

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
	return readValue(ctx, Request{Kind: KindRules}, body, func(f RuleFile) error {
		if len(f.Rules) == 0 {
			return errNoRules
		}
		return nil
	})
}

var errNoRules = errors.New("rules file contains no rules")

func parseRules(_ Request, body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var file, back RuleFile
	if err = yaml.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if len(file.Rules) == 0 {
		return nil, errNoRules
	}
	reply, err := json.Marshal(file)
	if err != nil {
		return nil, err
	}
	// JSON replaces bytes that are not text. A changed pattern would never
	// match, so refuse the file instead.
	if err = json.Unmarshal(reply, &back); err != nil {
		return nil, err
	}
	want, err := yaml.Marshal(file)
	if err != nil {
		return nil, err
	}
	if got, err := yaml.Marshal(back); err != nil || !bytes.Equal(got, want) {
		return nil, errors.New("rules file holds bytes that are not text")
	}
	return reply, nil
}

// ForgeRules unpacks asset from a YARA Forge archive whose signature the
// caller has checked, and leaves out the disabled rules. It returns the rule
// text and the number of rules in it. The caller compiles the text.
func ForgeRules(ctx context.Context, asset string, disabled []string, body io.Reader) (text []byte, count int, err error) {
	err = read(ctx, Request{Kind: KindForge, Asset: asset, Disabled: disabled}, body, func(reply []byte) error {
		head, rest, found := bytes.Cut(reply, []byte("\n"))
		n, convErr := strconv.Atoi(string(head))
		// Every counted rule has a line of its own.
		if !found || convErr != nil || n < 0 || strconv.Itoa(n) != string(head) || n > bytes.Count(rest, []byte("\n"))+1 {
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
	return append(fmt.Appendf(nil, "%d\n", countRules(text)), text...), nil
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

func countRules(text []byte) int {
	count := 0
	for line := range bytes.Lines(text) {
		if yara.RuleNameFromLine(strings.TrimSpace(string(line))) != "" {
			count++
		}
	}
	return count
}

// ReleaseTag reads the tag from GitHub's description of a release.
func ReleaseTag(ctx context.Context, body io.Reader) (string, error) {
	r, err := readValue(ctx, Request{Kind: KindRelease}, body, func(r releaseReply) error {
		if r.Tag == "" {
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
