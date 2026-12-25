// Package advisory holds the vulnerability data CSM matches installed
// software against: the signed feed the mirror publishes, and the simpler
// form the daemon keeps on disk after a parse worker has read that feed.
package advisory

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Ecosystem values a record may carry.
const (
	Composer        = "composer"
	NPM             = "npm"
	WordPressPlugin = "wordpress-plugin"
)

// Bounds on one feed. The feed built in 2026-12 holds about 60000 records.
const (
	maxRecords   = 500_000
	maxSources   = 16
	maxRanges    = 500
	maxText      = 1024
	maxVersion   = 64
	maxFeedBytes = 128 << 20
	// MaxInstalledBytes bounds the installed form a worker may return.
	MaxInstalledBytes = 64 << 20
)

var errTooLarge = errors.New("advisory feed is too large")

// Source names where records come from and the terms they are shared under.
type Source struct {
	Name    string `json:"name"`
	License string `json:"license"`
	URL     string `json:"url,omitempty"`
	Notice  string `json:"notice,omitempty"`
}

// Range is one span of affected versions. An empty From means every version
// up to To; an empty To means no fixed version is known.
type Range struct {
	From          string `json:"from,omitempty"`
	FromExclusive bool   `json:"from_exclusive,omitempty"`
	To            string `json:"to,omitempty"`
	ToInclusive   bool   `json:"to_inclusive,omitempty"`
}

// Record is one advisory for one package.
type Record struct {
	Ecosystem string  `json:"ecosystem"`
	Package   string  `json:"package"`
	ID        string  `json:"id"`
	CVE       string  `json:"cve,omitempty"`
	Severity  string  `json:"severity,omitempty"` // critical, high, medium, low or empty
	Title     string  `json:"title,omitempty"`
	URL       string  `json:"url,omitempty"`
	Ranges    []Range `json:"ranges"`
}

// Name is the identifier to show: the CVE when there is one.
func (r Record) Name() string {
	if r.CVE != "" {
		return r.CVE
	}
	return r.ID
}

// Feed is a complete set of advisories.
type Feed struct {
	Generated time.Time
	Sources   []Source
	Records   []Record
}

// Path is where the daemon keeps the installed feed.
func Path(statePath string) string {
	return filepath.Join(statePath, "advisories", "feed.bin")
}

func (f Feed) validate() error {
	if f.Generated.Unix() <= 0 {
		return errors.New("feed has no build time")
	}
	if len(f.Sources) == 0 || len(f.Sources) > maxSources {
		return fmt.Errorf("feed names %d sources", len(f.Sources))
	}
	if len(f.Records) == 0 || len(f.Records) > maxRecords {
		return fmt.Errorf("feed holds %d advisories", len(f.Records))
	}
	for i, s := range f.Sources {
		if err := s.validate(); err != nil {
			return fmt.Errorf("source %d: %w", i, err)
		}
	}
	for i, r := range f.Records {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("advisory %d: %w", i, err)
		}
	}
	return nil
}

func (s Source) validate() error {
	if s.Name == "" || s.License == "" {
		return errors.New("name and license are required")
	}
	for _, text := range []string{s.Name, s.License, s.Notice} {
		if err := checkText(text); err != nil {
			return err
		}
	}
	return checkLink(s.URL)
}

// Validate reports why a record may not be published or installed.
func (r Record) Validate() error {
	switch r.Ecosystem {
	case Composer, NPM, WordPressPlugin:
	default:
		return fmt.Errorf("unknown ecosystem %q", r.Ecosystem)
	}
	if r.Package == "" || r.ID == "" {
		return errors.New("package and id are required")
	}
	switch r.Severity {
	case "", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("unknown severity %q", r.Severity)
	}
	for _, text := range []string{r.Package, r.ID, r.CVE, r.Title} {
		if err := checkText(text); err != nil {
			return err
		}
	}
	if err := checkLink(r.URL); err != nil {
		return err
	}
	if len(r.Ranges) == 0 || len(r.Ranges) > maxRanges {
		return fmt.Errorf("%d version ranges", len(r.Ranges))
	}
	for _, v := range r.Ranges {
		if !validVersion(v.From) || !validVersion(v.To) {
			return fmt.Errorf("invalid version range %q to %q", v.From, v.To)
		}
	}
	return nil
}

func validVersion(v string) bool {
	return len(v) <= maxVersion && strings.IndexFunc(v, func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && !strings.ContainsRune(".-+_~", c)
	}) < 0
}

// checkText keeps feed text safe to print in terminals, logs and mail.
func checkText(s string) error {
	if len(s) > maxText || !utf8.ValidString(s) {
		return fmt.Errorf("text is not UTF-8 or longer than %d bytes", maxText)
	}
	if strings.ContainsFunc(s, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return errors.New("text holds characters that cannot be printed")
	}
	return nil
}

func checkLink(s string) error {
	if s == "" {
		return nil
	}
	if !strings.HasPrefix(s, "https://") || strings.ContainsAny(s, " \"<>") {
		return errors.New("link is not an https URL")
	}
	return checkText(s)
}
