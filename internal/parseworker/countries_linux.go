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
	db, err := mapFile(fds[0])
	if errors.Is(err, errEmptyFile) {
		return countryResult(CountryRangesResult{Refused: err.Error()}), nil
	}
	if err != nil {
		return workerproc.Frame{Error: err.Error()}, nil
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
