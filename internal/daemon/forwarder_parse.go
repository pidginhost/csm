package daemon

import (
	"bytes"
	"fmt"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

// parseValiasFileForFindings parses a valiases file and returns findings.
// Used by both the realtime watcher and tests.
func parseValiasFileForFindings(path, domain string, localDomains map[string]bool, knownForwarders []string) []alert.Finding {
	return parseValiasFileForFindingsFiltered(path, domain, localDomains, knownForwarders, true)
}

func parseValiasFileForFindingsFiltered(path, domain string, localDomains map[string]bool, knownForwarders []string, includeExternal bool) []alert.Finding {
	data, err := checks.ReadAccountFile(path)
	if finding, oversized := checks.OversizedFileFinding("email_suspicious_forwarder", path, err); oversized {
		return []alert.Finding{finding}
	}
	if err != nil {
		return nil
	}

	return valiasFindings(data, path, domain, localDomains, knownForwarders, includeExternal)
}

func valiasFindings(data []byte, path, domain string, localDomains map[string]bool, knownForwarders []string, includeExternal bool) []alert.Finding {
	findings, _ := valiasFindingsAndEntries(data, path, domain, localDomains, knownForwarders, includeExternal)
	return findings
}

// valiasFindingsAndEntries also returns the entries that it judged, with the
// destinations of included files.
func valiasFindingsAndEntries(data []byte, path, domain string, localDomains map[string]bool, knownForwarders []string, includeExternal bool) ([]alert.Finding, []checks.ValiasEntry) {
	entries, err := checks.ParseValiasEntries(bytes.NewReader(data), domain)
	if finding, oversized := checks.OversizedFileFinding("email_suspicious_forwarder", path, err); oversized {
		return []alert.Finding{finding}, nil
	}
	entries = checks.ExpandValiasIncludes(entries, domain)

	var findings []alert.Finding
	for _, e := range entries {
		localPart, mailDomain, d := e.LocalPart, e.Domain, e.Dest

		if checks.IsKnownForwarder(localPart, mailDomain, d, knownForwarders) {
			continue
		}

		if checks.IsPipeForwarder(d) {
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "email_pipe_forwarder",
				Message:  fmt.Sprintf("Pipe forwarder detected: %s@%s -> %s", localPart, mailDomain, d),
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: %s\nFile: %s%s", mailDomain, localPart, d, path, e.ListDetails()),
			})
			continue
		}

		if d == "/dev/null" {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "email_suspicious_forwarder",
				Message:  fmt.Sprintf("Mail blackhole: %s@%s -> /dev/null", localPart, mailDomain),
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: /dev/null\nFile: %s%s", mailDomain, localPart, path, e.ListDetails()),
			})
			continue
		}

		if includeExternal && e.IsExternal(localDomains) {
			msg := fmt.Sprintf("External forwarder: %s@%s -> %s", localPart, mailDomain, d)
			if localPart == "*" {
				msg = fmt.Sprintf("Wildcard catch-all to external: *@%s -> %s", mailDomain, d)
			}
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "email_suspicious_forwarder",
				Message:  msg,
				Details:  fmt.Sprintf("Domain: %s\nLocal part: %s\nDestination: %s\nFile: %s%s", mailDomain, localPart, d, path, e.ListDetails()),
			})
		}
	}

	return findings, entries
}
