package geoip

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/oschwald/maxminddb-golang/v2"
)

// ErrRefused means a reader read the content and found it malformed. Any
// other error says nothing about the content.
var ErrRefused = errors.New("GeoIP data refused")

// Reader parses GeoIP content in another process. Files are passed open;
// the caller closes them.
type Reader interface {
	// Unpack writes the database of edition in archive to out.
	Unpack(ctx context.Context, archive, out *os.File, edition string) error
	// Verify checks the whole tree and every record of a database.
	Verify(ctx context.Context, db *os.File) error
}

// openDatabase opens a database file to hand to a Reader.
func openDatabase(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- CSM's own database folder.
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// VerifyMMDB is the worker's side of Reader.Verify.
func VerifyMMDB(data []byte) error {
	db, err := maxminddb.OpenBytes(data)
	if err != nil {
		return err
	}
	// Opening reads metadata but does not check the tree or data records.
	return db.Verify()
}

// ExtractMMDB is the worker's side of Reader.Unpack: it copies the .mmdb file
// of a tar.gz stream to w.
// MaxMind tar.gz archives contain a single directory with the .mmdb inside,
// e.g. GeoLite2-City_20260328/GeoLite2-City.mmdb
func ExtractMMDB(r io.Reader, w io.Writer, edition string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(io.LimitReader(gz, maxArchiveSize))
	suffix := edition + ".mmdb"

	for {
		header, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("no %s found in archive", suffix)
		}
		if err != nil {
			return fmt.Errorf("reading tar: %w", err)
		}

		if header.Typeflag != tar.TypeReg {
			continue
		}
		if !strings.HasSuffix(header.Name, suffix) {
			continue
		}
		if header.Size > MaxDatabaseBytes {
			return fmt.Errorf("archive entry too large: %d bytes", header.Size)
		}

		if _, err := io.Copy(w, tr); err != nil {
			return fmt.Errorf("writing mmdb: %w", err)
		}
		return nil
	}
}

// InProcess parses in the calling process. It is for tests only.
type InProcess struct{}

func refuse(err error) error {
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return nil
}

// Unpack implements Reader.
func (InProcess) Unpack(_ context.Context, archive, out *os.File, edition string) error {
	return refuse(ExtractMMDB(archive, out, edition))
}

// Verify implements Reader.
func (InProcess) Verify(_ context.Context, db *os.File) error {
	data, err := io.ReadAll(db)
	if err != nil {
		return err
	}
	return refuse(VerifyMMDB(data))
}
