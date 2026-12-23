package checks

import (
	"context"
	"os"

	"github.com/pidginhost/csm/internal/alert"
)

// The fixes as a caller without site authority runs them.
func fixPermissions(path, checkType string) RemediationResult {
	result, _ := SiteTarget{}.fixPermissions(path, checkType)
	return result
}

func fixQuarantine(path string) RemediationResult { return SiteTarget{}.fixQuarantine(path) }

func fixKillAndQuarantine(ctx context.Context, path, details string) RemediationResult {
	return SiteTarget{}.fixKillAndQuarantine(ctx, path, details)
}

func fixHtaccess(path string) RemediationResult { return SiteTarget{}.fixHtaccess(path) }

func quarantineResolvedTarget(path string, info os.FileInfo) RemediationResult {
	return quarantineVerifiedTarget(path, info, nil, "")
}

func cleanHtaccessFileIdentified(path string, expected os.FileInfo) RemediationResult {
	return SiteTarget{}.cleanHtaccessFile(path, expected, nil)
}

func verifyWriteBit(path string, bit os.FileMode, label string) VerifyResult {
	return SiteTarget{}.verifyWriteBit(path, bit, label)
}

func verifyHtaccessClean(path string, audit func(string, []byte) ([]alert.Finding, []htaccessByteRange)) VerifyResult {
	return SiteTarget{}.verifyHtaccessClean(path, audit)
}

func truncateFilePreservingIdentity(path string, expected os.FileInfo) error {
	return (*sitePin)(nil).truncate(path, expected)
}
