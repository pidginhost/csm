package checks

import (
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

func readOwnedFile(f *os.File) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fileOwnerTrusted(info) {
		return io.ReadAll(f)
	}
	var data []byte
	if info.Size() <= accountFileMaxBytes {
		// The file can still grow while it is read.
		if data, err = io.ReadAll(io.LimitReader(f, accountFileMaxBytes+1)); err != nil {
			return nil, err
		}
	}
	if info.Size() > accountFileMaxBytes || len(data) > accountFileMaxBytes {
		return nil, &os.PathError{Op: "read", Path: f.Name(), Err: errAccountFileTooLarge}
	}
	return data, nil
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
