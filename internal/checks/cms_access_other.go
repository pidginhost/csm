//go:build !linux

package checks

// Only Linux production hosts use POSIX access ACLs.
func cmsModeSufficient(string) bool { return true }
