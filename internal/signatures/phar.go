package signatures

import (
	"sync/atomic"

	"github.com/pidginhost/csm/internal/phar"
)

// PharSplitter splits a PHP archive outside this process, or reports false.
type PharSplitter interface {
	SplitPhar(data []byte) ([]phar.Part, bool)
}

var pharSplitter atomic.Pointer[PharSplitter]

// SetPharSplitter installs the splitter all scanners use, or removes it with
// nil. Without one a PHP archive is scanned as one piece: this package never
// unpacks a tenant's archive itself.
func SetPharSplitter(s PharSplitter) {
	if s == nil {
		pharSplitter.Store(nil)
		return
	}
	pharSplitter.Store(&s)
}

func splitPhar(data []byte) ([]phar.Part, bool) {
	if s := pharSplitter.Load(); s != nil {
		return (*s).SplitPhar(data)
	}
	return nil, false
}
