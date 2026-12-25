package parseworker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/workerproc"
)

func countryRanges(req workerproc.Frame, fds []*os.File) (workerproc.Frame, []*os.File) {
	if len(fds) != 1 {
		return workerproc.Frame{Error: fmt.Sprintf("country_ranges takes one descriptor, got %d", len(fds))}, nil
	}
	var args CountryRangesArgs
	dec := json.NewDecoder(bytes.NewReader(req.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&args); err != nil {
		return workerproc.Frame{Error: fmt.Sprintf("country_ranges arguments: %v", err)}, nil
	}
	st, err := fds[0].Stat()
	if err != nil {
		return workerproc.Frame{Error: err.Error()}, nil
	}
	if !st.Mode().IsRegular() {
		return workerproc.Frame{Error: "country_ranges descriptor is not a regular file"}, nil
	}
	if st.Size() == 0 {
		return countryResult(CountryRangesResult{Refused: "empty file"}), nil
	}
	// Mapped, not read: the kernel can drop the pages of a database that is
	// larger than the memory this worker may hold.
	db, err := unix.Mmap(int(fds[0].Fd()), 0, int(st.Size()), unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		return workerproc.Frame{Error: fmt.Sprintf("map database: %v", err)}, nil
	}
	defer func() { _ = unix.Munmap(db) }()
	out, err := memfd("csm-country-ranges")
	if err != nil {
		return workerproc.Frame{Error: err.Error()}, nil
	}
	built, err := geoip.WriteCountryRanges(out, db, args.Codes)
	if err != nil {
		_ = out.Close()
		return countryResult(CountryRangesResult{Refused: cleanText(err.Error(), maxIncomplete)}), nil
	}
	if err := sealFile(out); err != nil {
		_ = out.Close()
		return workerproc.Frame{Error: fmt.Sprintf("seal country ranges: %v", err)}, nil
	}
	return countryResult(CountryRangesResult{Built: built.Unix()}), []*os.File{out}
}

func countryResult(r CountryRangesResult) workerproc.Frame {
	payload, _ := json.Marshal(r) // A number and a string cannot fail to marshal.
	return workerproc.Frame{Payload: payload}
}
