package checks

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/platform"
)

// SiteUse is a set of things a site source permits for its root.
type SiteUse uint8

const (
	SiteUseScan SiteUse = 1 << iota
	SiteUseGrant
	SiteUseFileAction
	SiteUseAccountResponse
)

// siteSourceUses is the authority of one declaration. A mapping that only
// applies under a condition is evidence for scans, never for writes or
// account responses.
func siteSourceUses(conditional bool) SiteUse {
	if conditional {
		return SiteUseScan
	}
	return SiteUseScan | SiteUseGrant | SiteUseFileAction | SiteUseAccountResponse
}

// SiteSource is one declaration that names a site root: a web server
// directive or a configured account root.
type SiteSource struct {
	Family platform.WebServer
	// Kind is the directive or setting, such as "DocumentRoot", "Alias",
	// "UserDir", "root" or "account_roots".
	Kind string
	File string
	// Line is one-based, 0 when no line applies.
	Line int
	// Path is the path as declared, before resolution.
	Path string
	// Links lists the links followed from Path to the root.
	Links       []string
	Conditional bool
	Uses        SiteUse
}

// siteRootCandidate is a declared root before path validation: Path is
// absolute and cleaned but not resolved.
type siteRootCandidate struct {
	Path   string
	Source SiteSource
	// UserDir must still start at the account home checked during expansion.
	home *apacheUserHome
}

// SiteRoot is one validated site directory and every source naming it.
type SiteRoot struct {
	Path     string
	Dev, Ino uint64
	UID      uint32
	// Account is empty when the owner is not an eligible local account.
	Account string
	Sources []SiteSource
}

// SiteIssueSeverity says whether an issue costs discovery completeness.
type SiteIssueSeverity uint8

const (
	// SiteIssueGap means some site may be missing from the result. It is
	// the zero value so an unset severity never reads as complete.
	SiteIssueGap SiteIssueSeverity = iota
	// SiteIssueWarn leaves the result complete but is worth telling the
	// operator.
	SiteIssueWarn
)

// SiteIssue is one discovery diagnostic. Source may be partial. Every text
// field is escaped; none carries a raw configuration line.
type SiteIssue struct {
	Source SiteSource
	// Path is the affected path or directive argument.
	Path     string
	Reason   string
	Remedy   string
	Severity SiteIssueSeverity
}

// SiteRoots is one discovery snapshot.
type SiteRoots struct {
	// Roots is sorted by path.
	Roots    []SiteRoot
	Issues   []SiteIssue
	Complete bool
}

// newSiteIssue builds an issue with every text field escaped. Configuration
// files and tenant directories can hold terminal control sequences.
func newSiteIssue(src SiteSource, path, reason, remedy string, severity SiteIssueSeverity) SiteIssue {
	src.Kind = escapeSiteText(src.Kind)
	src.File = escapeSiteText(src.File)
	src.Path = escapeSiteText(src.Path)
	src.Links = slices.Clone(src.Links)
	for i, link := range src.Links {
		src.Links[i] = escapeSiteText(link)
	}
	return SiteIssue{
		Source:   src,
		Path:     escapeSiteText(path),
		Reason:   escapeSiteText(reason),
		Remedy:   escapeSiteText(remedy),
		Severity: severity,
	}
}

// escapeSiteText writes control and format characters, invalid UTF-8 and
// backslashes as escapes, so a diagnostic cannot drive a terminal or hide
// text and an escape in the input stays distinguishable.
func escapeSiteText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\':
			b.WriteString(`\\`)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			if r < 0x100 {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// siteIssueFromConfig converts a configuration read problem. Any part of
// the tree that was not read may declare a site, so it is a gap.
func siteIssueFromConfig(fam platform.WebServer, i webConfigIssue) SiteIssue {
	return newSiteIssue(SiteSource{Family: fam, File: i.File, Line: i.Line}, i.Target, i.Reason,
		"Fix the web server configuration so every included file is a readable root-owned file, then rerun discovery.", SiteIssueGap)
}
