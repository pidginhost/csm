package parseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/workerproc"
)

// OpCountryRanges reads the ranges of countries from a GeoLite2 database. The
// payload is a CountryRangesArgs and the database is the one descriptor; the
// reply carries the ranges as a sealed memfd, or a Refused reason and no
// descriptor.
const OpCountryRanges = "country_ranges"

// CountryRangesArgs are the country_ranges arguments.
type CountryRangesArgs struct {
	Codes []string `json:"codes"`
}

// CountryRangesResult is the country_ranges reply. Built is a Unix time.
type CountryRangesResult struct {
	Built   int64  `json:"built,omitempty"`
	Refused string `json:"refused,omitempty"`
}

// countryTimeout bounds the pass over one database, on a slow disk too.
const countryTimeout = 3 * time.Minute

// ReadCountryRanges reads the ranges of codes from db in a worker of its own.
// A database the worker refuses is an error that is not a worker failure.
func ReadCountryRanges(ctx context.Context, cfg ListerConfig, db *os.File, codes []string) (geoip.CountryRanges, error) {
	proc, err := workerproc.New(workerproc.Config{
		Name:      "parse worker (countries)",
		Launch:    cfg.Launch,
		Timeout:   countryTimeout,
		Limits:    Limits,
		Log:       cfg.Log,
		OnFailure: cfg.OnFailure,
		OnJob:     cfg.OnJob,
	})
	if err != nil {
		return geoip.CountryRanges{}, err
	}
	defer func() { _ = proc.Stop() }()
	payload, err := json.Marshal(CountryRangesArgs{Codes: codes})
	if err != nil {
		return geoip.CountryRanges{}, err
	}
	var res CountryRangesResult
	var out geoip.CountryRanges
	_, fds, err := proc.Call(ctx, workerproc.Frame{Op: OpCountryRanges, Payload: payload}, []*os.File{db},
		func(reply workerproc.Frame, fds []*os.File) (bool, error) {
			res = CountryRangesResult{}
			if json.Unmarshal(reply.Payload, &res) != nil {
				return false, errors.New("invalid country_ranges reply")
			}
			// The worker marshals this struct. Unmarshal alone accepts
			// duplicate keys, alternate casing and null scalar fields.
			canonical, _ := json.Marshal(res)
			if !bytes.Equal(reply.Payload, canonical) {
				return false, errors.New("noncanonical country_ranges reply")
			}
			if res.Refused != "" {
				if res.Built != 0 || len(fds) != 0 {
					return false, errors.New("refused database came with a timestamp or data")
				}
				return false, checkText(res.Refused, maxIncomplete)
			}
			// A zero time signals failure to the CLI and suppresses reload.
			out.Built = time.Unix(res.Built, 0).UTC()
			if res.Built <= 0 || out.Built.Year() > 9999 {
				return false, errors.New("invalid country database build time")
			}
			data, readErr := readSealed(fds, geoip.MaxCountryRangesBytes)
			if readErr != nil {
				return false, readErr
			}
			out.Ranges, readErr = geoip.ParseCountryRanges(data, codes)
			return false, readErr
		})
	if workerproc.FailureReason(err) == workerproc.ReasonProtocol {
		return geoip.CountryRanges{}, remoteProtocolError{err}
	}
	if err != nil {
		return geoip.CountryRanges{}, err
	}
	for _, fd := range fds {
		_ = fd.Close()
	}
	if res.Refused != "" {
		return geoip.CountryRanges{}, fmt.Errorf("country database refused: %s", res.Refused)
	}
	return out, nil
}
