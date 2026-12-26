package checks

import (
	"errors"
	"os"
)

// webConfigInput is the filesystem the Apache and nginx readers see. Audit
// checks read what the server would read; site discovery reads only files
// a tenant cannot steer.
type webConfigInput interface {
	ReadFile(path string) ([]byte, error)
	ReadDir(path string) ([]os.DirEntry, error)
	Stat(path string) (os.FileInfo, error)
	// Glob returns the matches found and a non-nil error when any
	// directory the pattern needed could not be listed.
	Glob(pattern string, syntax pathGlobSyntax) ([]string, error)
}

var errWebConfigUnlisted = errors.New("include directory unreadable")

// auditWebConfigInput reads through osFS, as the audit checks always have.
type auditWebConfigInput struct{}

func (auditWebConfigInput) ReadFile(path string) ([]byte, error)       { return osFS.ReadFile(path) }
func (auditWebConfigInput) ReadDir(path string) ([]os.DirEntry, error) { return osFS.ReadDir(path) }
func (auditWebConfigInput) Stat(path string) (os.FileInfo, error)      { return osFS.Stat(path) }

func (auditWebConfigInput) Glob(pattern string, syntax pathGlobSyntax) ([]string, error) {
	matches, listed := checkedPathGlob(pattern, 0, syntax, osFS)
	if !listed {
		return matches, errWebConfigUnlisted
	}
	return matches, nil
}

// reportingWebConfigInput passes every failed read to onError, for a check that
// must know whether it saw the whole configuration.
type reportingWebConfigInput struct {
	webConfigInput
	onError readErrorFunc
}

func (in reportingWebConfigInput) ReadFile(path string) ([]byte, error) {
	data, err := in.webConfigInput.ReadFile(path)
	in.onError.report(err)
	return data, err
}

func (in reportingWebConfigInput) ReadDir(path string) ([]os.DirEntry, error) {
	entries, err := in.webConfigInput.ReadDir(path)
	in.onError.report(err)
	return entries, err
}

func (in reportingWebConfigInput) Stat(path string) (os.FileInfo, error) {
	info, err := in.webConfigInput.Stat(path)
	in.onError.report(err)
	return info, err
}

func (in reportingWebConfigInput) Glob(pattern string, syntax pathGlobSyntax) ([]string, error) {
	matches, err := in.webConfigInput.Glob(pattern, syntax)
	in.onError.report(err)
	return matches, err
}

// webConfigUntrusted is a discovery input refusal: the named path, or one
// that controls it, could be changed by someone other than root.
type webConfigUntrusted struct {
	path, reason string
}

func (e *webConfigUntrusted) Error() string { return e.path + ": " + e.reason }

// webConfigFailure is the issue reason for err: a trust refusal names
// itself, anything else keeps the reader's own reason.
func webConfigFailure(err error, reason string) string {
	var refused *webConfigUntrusted
	if errors.As(err, &refused) {
		return "untrusted: " + refused.Error()
	}
	return reason
}
