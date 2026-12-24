package checks

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/pidginhost/csm/internal/alert"
)

// accountFileMaxBytes limits whole-file reads of files an account owns. A
// sparse file can claim any size at no cost to the account.
const accountFileMaxBytes = contentFingerprintMaxBytes

var errAccountFileTooLarge = errors.New("file is too large to check")

// fileOwnerTrusted exempts files of root and of CSM itself: state, caches and
// feeds keep working at their real size.
var fileOwnerTrusted = func(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || int(st.Uid) == os.Geteuid())
}

// Keep the same limit on the open descriptor even if it grows after Stat.
func ownedFileReader(f *os.File) (io.Reader, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fileOwnerTrusted(info) {
		return f, nil
	}
	return boundedAccountReader(f, info)
}

func boundedAccountReader(f *os.File, info os.FileInfo) (io.Reader, error) {
	if info.Size() > accountFileMaxBytes {
		return nil, oversizedReadError(f)
	}
	return &accountReader{limited: io.LimitedReader{R: f, N: accountFileMaxBytes + 1}, file: f}, nil
}

func readAccountSettings(f *os.File) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	r, err := boundedAccountReader(f, info)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

type accountReader struct {
	limited io.LimitedReader
	file    *os.File
}

// Keep the probe byte out of parsers and hashes. EOF would make a partial
// file look complete to callers that stream it.
func (r *accountReader) Read(p []byte) (int, error) {
	n, err := r.limited.Read(p)
	if n > 0 && r.limited.N == 0 {
		return n - 1, oversizedReadError(r.file)
	}
	return n, err
}

func oversizedReadError(f *os.File) error {
	return &os.PathError{Op: "read", Path: f.Name(), Err: errAccountFileTooLarge}
}

func readOwnedFile(f *os.File) ([]byte, error) {
	r, err := ownedFileReader(f)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// HashAccountFile streams a complete account file or returns no digest.
func HashAccountFile(path string) (string, error) {
	return hashAccountFile(realOS{}, path)
}

func hashAccountFile(fs OS, path string) (string, error) {
	f, err := fs.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	r, err := ownedFileReader(f)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// ReadAccountFile reads a file an account may own, within the size limit.
func ReadAccountFile(path string) ([]byte, error) { return realOS{}.ReadFile(path) }

// OversizedFileFinding reports a file that err says was too large to check,
// so padding cannot hide its content.
func OversizedFileFinding(check, path string, err error) (alert.Finding, bool) {
	if !errors.Is(err, errAccountFileTooLarge) {
		return alert.Finding{}, false
	}
	return alert.Finding{
		Severity: alert.High,
		Check:    check,
		Message:  fmt.Sprintf("File is too large to check: %s", path),
		Details:  fmt.Sprintf("File: %s\nIts content was not checked. A file of this kind is normally small; review it.", path),
		FilePath: path,
	}, true
}

// The runner hides its caller's CoverageGaps handle from workers. Only
// the private path collector is visible while the scan is in progress.
func preserveOversizedConfig(ctx context.Context, owner, path string) {
	if ctx == nil || ctx.Value(coveragePathCollectorContextKey{}) == nil {
		markCheckIncomplete(ctx, owner)
		return
	}
	recordCoverageGapPaths(ctx, owner, coveragePathAliases(path))
}
