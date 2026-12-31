package parseworker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/workerproc"
)

var errEmptyFile = errors.New("empty file")

// mapFile maps an open database. Mapped, not read: the kernel can drop the
// pages of a database that is larger than the memory this worker may hold.
func mapFile(f *os.File) ([]byte, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("descriptor is not a regular file")
	}
	if st.Size() == 0 {
		return nil, errEmptyFile
	}
	data, err := unix.Mmap(int(f.Fd()), 0, int(st.Size()), unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("map database: %w", err)
	}
	return data, nil
}

func unpackGeoIP(req workerproc.Frame, fds []*os.File) workerproc.Frame {
	var args GeoIPUnpackArgs
	if err := geoipArgs(req, fds, 2, &args); err != nil {
		return workerproc.Frame{Error: err.Error()}
	}
	return geoipResult(geoip.ExtractMMDB(fds[0], fds[1], args.Edition))
}

func verifyGeoIP(req workerproc.Frame, fds []*os.File) workerproc.Frame {
	if err := geoipArgs(req, fds, 1, &struct{}{}); err != nil {
		return workerproc.Frame{Error: err.Error()}
	}
	data, err := mapFile(fds[0])
	if errors.Is(err, errEmptyFile) {
		return geoipResult(err)
	}
	if err != nil {
		return workerproc.Frame{Error: err.Error()}
	}
	defer func() { _ = unix.Munmap(data) }()
	return geoipResult(geoip.VerifyMMDB(data))
}

func lookupGeoIP(req workerproc.Frame, fds []*os.File) workerproc.Frame {
	var args GeoIPLookupArgs
	if err := geoipArgs(req, fds, len(fds), &args); err != nil {
		return workerproc.Frame{Error: err.Error()}
	}
	if len(args.Addrs) > geoip.MaxLookupBatch {
		return workerproc.Frame{Error: fmt.Sprintf("%d addresses, at most %d", len(args.Addrs), geoip.MaxLookupBatch)}
	}
	var dbs [2][]byte // city, network
	next := 0
	for i, present := range []bool{args.City, args.ASN} {
		if !present {
			continue
		}
		if next == len(fds) {
			return workerproc.Frame{Error: "a database is missing"}
		}
		data, err := mapFile(fds[next])
		next++
		if errors.Is(err, errEmptyFile) {
			dbs[i] = []byte{}
			continue
		}
		if err != nil {
			return workerproc.Frame{Error: err.Error()}
		}
		defer func() { _ = unix.Munmap(data) }()
		dbs[i] = data
	}
	if next == 0 || next != len(fds) {
		return workerproc.Frame{Error: fmt.Sprintf("%d descriptors for %d databases", len(fds), next)}
	}
	infos, err := geoip.LookupMMDB(dbs[0], dbs[1], args.Addrs)
	if err != nil {
		return geoipResult(err)
	}
	payload, _ := json.Marshal(GeoIPResult{Infos: infos}) // Strings and a number cannot fail to marshal.
	return workerproc.Frame{Payload: payload}
}

func geoipArgs(req workerproc.Frame, fds []*os.File, want int, args any) error {
	if len(fds) != want {
		return fmt.Errorf("%s takes %d descriptors, got %d", req.Op, want, len(fds))
	}
	dec := json.NewDecoder(bytes.NewReader(req.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(args); err != nil {
		return fmt.Errorf("%s arguments: %w", req.Op, err)
	}
	return nil
}

// geoipResult reports what is wrong with the content, or nothing.
func geoipResult(refused error) workerproc.Frame {
	var res GeoIPResult
	if refused != nil {
		if res.Refused = cleanText(refused.Error(), maxIncomplete); res.Refused == "" {
			res.Refused = "unreadable"
		}
	}
	payload, _ := json.Marshal(res) // One string cannot fail to marshal.
	return workerproc.Frame{Payload: payload}
}
