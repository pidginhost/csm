package geoip

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"strings"
	"syscall"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/pidginhost/csm/internal/remotedata"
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
	// Lookup answers for each of addrs, at most MaxLookupBatch, in their
	// order, with only the fields of the databases set. Either file may be
	// nil. Without addrs it only checks that the databases open.
	Lookup(ctx context.Context, city, asn *os.File, addrs []netip.Addr) ([]Info, error)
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

// MaxLookupBatch is the most addresses one Reader.Lookup takes.
const MaxLookupBatch = 100

// MaxMind GeoLite2 record structures
type cityRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
}

type asnRecord struct {
	ASN uint   `maxminddb:"autonomous_system_number"`
	Org string `maxminddb:"autonomous_system_organization"`
}

// LookupMMDB is the worker's side of Reader.Lookup. A nil database is absent.
// Without addrs it refuses a database that does not open. With them, one
// usable database is enough.
func LookupMMDB(city, asn []byte, addrs []netip.Addr) ([]Info, error) {
	var readers [2]*maxminddb.Reader
	var errs []error
	for i, data := range [][]byte{city, asn} {
		if data == nil {
			continue
		}
		r, err := maxminddb.OpenBytes(data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		readers[i] = r
	}
	if len(errs) > 0 && (len(addrs) == 0 || readers == [2]*maxminddb.Reader{}) {
		return nil, errors.Join(errs...)
	}
	infos := make([]Info, len(addrs))
	for i, addr := range addrs {
		infos[i] = lookupOne(readers[0], readers[1], addr)
	}
	return infos, nil
}

func lookupOne(city, asn *maxminddb.Reader, addr netip.Addr) Info {
	info := Info{IP: addr.String()}
	if city != nil {
		var record cityRecord
		result := city.Lookup(addr)
		if err := result.Decode(&record); err == nil {
			if validCountry(record.Country.ISOCode) {
				info.Country = record.Country.ISOCode
			}
			info.CountryName = remotedata.CleanText(record.Country.Names["en"])
			info.City = remotedata.CleanText(record.City.Names["en"])
			// The prefix of an IPv4 address in a database without IPv4 is an
			// IPv6 one.
			if prefix := result.Prefix(); prefix.Contains(addr) {
				info.Network = prefix.Masked().String()
			}
		}
	}
	if asn != nil {
		var record asnRecord
		if err := asn.Lookup(addr).Decode(&record); err == nil && record.ASN <= math.MaxUint32 {
			info.ASN = record.ASN
			info.ASOrg = remotedata.CleanText(record.Org)
		}
	}
	return info
}

func validCountry(code string) bool {
	return len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

// CheckInfo returns an error unless info is what LookupMMDB can say about
// addr.
func CheckInfo(addr netip.Addr, info Info) error {
	if info.IP != addr.String() {
		return errors.New("answer for another address")
	}
	if info.Country != "" && !validCountry(info.Country) {
		return errors.New("invalid country code")
	}
	for _, text := range []string{info.CountryName, info.City, info.ASOrg} {
		if text != remotedata.CleanText(text) {
			return errors.New("invalid text")
		}
	}
	if info.ASN > math.MaxUint32 {
		return errors.New("invalid network number")
	}
	if info.Network != "" {
		prefix, err := netip.ParsePrefix(info.Network)
		if err != nil || prefix.Masked().String() != info.Network || !prefix.Contains(addr) {
			return errors.New("invalid network")
		}
	}
	rest := info
	rest.IP, rest.Country, rest.CountryName, rest.City, rest.ASN, rest.ASOrg, rest.Network = "", "", "", "", 0, "", ""
	if rest != (Info{}) {
		return errors.New("fields no database has")
	}
	return nil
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

		if _, err := io.CopyN(w, tr, header.Size); err != nil {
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
	data, err := readFile(db)
	if err != nil {
		return err
	}
	return refuse(VerifyMMDB(data))
}

// Lookup implements Reader.
func (InProcess) Lookup(_ context.Context, city, asn *os.File, addrs []netip.Addr) ([]Info, error) {
	cityData, cityErr := readFile(city)
	asnData, asnErr := readFile(asn)
	if err := errors.Join(cityErr, asnErr); err != nil {
		return nil, err
	}
	infos, err := LookupMMDB(cityData, asnData, addrs)
	return infos, refuse(err)
}

func readFile(f *os.File) ([]byte, error) {
	if f == nil {
		return nil, nil
	}
	return io.ReadAll(io.NewSectionReader(f, 0, math.MaxInt64))
}
