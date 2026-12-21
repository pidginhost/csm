//go:build !linux

package checks

import "os"

// Site discovery runs only on Linux; elsewhere every source is refused.
type trustedWebConfigInput struct{}

func newTrustedWebConfigInput() webConfigInput { return trustedWebConfigInput{} }

func trustedWebConfigUnsupported(path string) error {
	return &webConfigUntrusted{path, "trusted reads need Linux"}
}

func (trustedWebConfigInput) ReadFile(path string) ([]byte, error) {
	return nil, trustedWebConfigUnsupported(path)
}

func (trustedWebConfigInput) ReadDir(path string) ([]os.DirEntry, error) {
	return nil, trustedWebConfigUnsupported(path)
}

func (trustedWebConfigInput) Stat(path string) (os.FileInfo, error) {
	return nil, trustedWebConfigUnsupported(path)
}

func (trustedWebConfigInput) Glob(pattern string, _ pathGlobSyntax) ([]string, error) {
	return nil, trustedWebConfigUnsupported(pattern)
}
