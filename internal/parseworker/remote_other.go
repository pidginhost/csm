//go:build !linux

package parseworker

import (
	"errors"
	"io"
	"os"
)

func bodyFile(io.Reader) (*os.File, error) {
	return nil, errors.New("parseworker: remote replies require Linux")
}
