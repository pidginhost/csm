package checks

// SetAccountHomeRootsForTest points account-root discovery at roots and
// returns a function that restores the previous source. For tests only.
func SetAccountHomeRootsForTest(roots []string) (restore func()) {
	prev := accountHomeRoots
	accountHomeRoots = func() []string { return roots }
	return func() { accountHomeRoots = prev }
}

// SetQuarantineDirForTest redirects quarantine moves to dir and returns a
// function that restores the previous directory. For tests only.
func SetQuarantineDirForTest(dir string) (restore func()) {
	prev := quarantineDir
	quarantineDir = dir
	return func() { quarantineDir = prev }
}

// SetEximSpoolDirsForTest points Exim spool lookups at dirs and returns a
// function that restores the previous directories. For tests only.
func SetEximSpoolDirsForTest(dirs []string) (restore func()) {
	prev := eximSpoolDirs
	eximSpoolDirs = dirs
	return func() { eximSpoolDirs = prev }
}

// SetHtaccessBackupDirForTest redirects pre-clean backups to dir and returns
// a function that restores the previous directory. For tests only.
func SetHtaccessBackupDirForTest(dir string) (restore func()) {
	prev := htaccessBackupDirRoot
	htaccessBackupDirRoot = dir
	return func() { htaccessBackupDirRoot = prev }
}

// SetJailMountRootsForTest is a test seam for webui restore tests.
func SetJailMountRootsForTest(roots []string) (restore func()) {
	prev := jailMountRoots
	jailMountRoots = func() []string { return roots }
	return func() { jailMountRoots = prev }
}

// SetSiteOwnerForTest replaces the lookup of a site's account and returns a
// function that restores it. For tests outside this package.
func SetSiteOwnerForTest(owner func(uid uint32) (name string, ok bool, err error)) (restore func()) {
	prev := siteOwner
	siteOwner = owner
	return func() { siteOwner = prev }
}

// SetQuarantineFixRootsForTest replaces the roots a quarantine may reach
// without a found site, temp trees included, and returns a function that
// restores them. For tests outside this package.
func SetQuarantineFixRootsForTest(roots []string) (restore func()) {
	prev := fixQuarantineAllowedRoots
	fixQuarantineAllowedRoots = roots
	return func() { fixQuarantineAllowedRoots = prev }
}
