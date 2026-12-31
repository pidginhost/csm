package parseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/workerproc"
)

// The GeoIP operations. All reply with a GeoIPResult and no descriptor.
const (
	// OpUnpackGeoIP writes the database of a downloaded archive, the first
	// descriptor, to the second. The payload is a GeoIPUnpackArgs.
	OpUnpackGeoIP = "unpack_geoip"
	// OpVerifyGeoIP checks a whole database, the one descriptor.
	OpVerifyGeoIP = "verify_geoip"
	// OpLookupGeoIP looks addresses up in the databases passed as
	// descriptors. The payload is a GeoIPLookupArgs.
	OpLookupGeoIP = "lookup_geoip"
)

// GeoIPUnpackArgs are the unpack_geoip arguments.
type GeoIPUnpackArgs struct {
	Edition string `json:"edition"`
}

// GeoIPLookupArgs are the lookup_geoip arguments. City and ASN say which
// databases are passed, in that order.
type GeoIPLookupArgs struct {
	City  bool         `json:"city"`
	ASN   bool         `json:"asn"`
	Addrs []netip.Addr `json:"addrs"`
}

// GeoIPResult is the reply to every GeoIP operation. Infos has one answer for
// each address of a lookup.
type GeoIPResult struct {
	Infos   []geoip.Info `json:"infos,omitempty"`
	Refused string       `json:"refused,omitempty"`
}

// GeoIPSlots is the number of workers a GeoIPReader runs: an update must not
// hold up lookups.
const GeoIPSlots = 2

const (
	geoipLookupSlot = iota
	geoipUpdateSlot
)

// geoipUpdateTimeout bounds unpacking or checking one database, on a slow
// disk too.
const geoipUpdateTimeout = 3 * time.Minute

// geoipLookupTimeout bounds one batch. Callers wait less.
const geoipLookupTimeout = 10 * time.Second

// geoipLimits takes no descriptor back.
var geoipLimits = workerproc.Limits{MaxFrameBytes: WorkerLimits.MaxFrameBytes}

// GeoIPFileSize is the LimitFSIZE the worker of slot needs.
func GeoIPFileSize(slot int) uint64 {
	if slot == geoipUpdateSlot {
		return geoip.MaxDatabaseBytes
	}
	return 0
}

// GeoIPReader is the geoip.Reader that parses in parse workers.
type GeoIPReader struct {
	pool     *workerproc.Pool
	lifetime context.Context
	cancel   context.CancelFunc
}

// NewGeoIPReader starts no worker. cfg.Launch gives each slot, in
// 0..GeoIPSlots-1, its launcher.
func NewGeoIPReader(cfg RemoteConfig) (*GeoIPReader, error) {
	pool, err := workerproc.NewPool(workerproc.PoolConfig{Size: GeoIPSlots, Config: func(slot int) workerproc.Config {
		conf := workerproc.Config{
			Name:        "parse worker (geoip lookup)",
			Launch:      cfg.Launch(slot),
			Timeout:     geoipLookupTimeout,
			Limits:      geoipLimits,
			Log:         cfg.Log,
			OnJob:       cfg.OnJob,
			IdleTimeout: 10 * time.Minute,
		}
		if slot == geoipUpdateSlot {
			conf.Name, conf.Timeout = "parse worker (geoip update)", geoipUpdateTimeout
			// A process that read a hostile archive must not get to vouch
			// for the database that came out of it.
			conf.MaxJobs = 1
		}
		return conf
	}})
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &GeoIPReader{pool: pool, lifetime: lifetime, cancel: cancel}, nil
}

// Unpack implements geoip.Reader.
func (r *GeoIPReader) Unpack(ctx context.Context, archive, out *os.File, edition string) error {
	_, err := r.call(ctx, geoipUpdateSlot, OpUnpackGeoIP, GeoIPUnpackArgs{Edition: edition}, archive, out)
	return err
}

// Verify implements geoip.Reader.
func (r *GeoIPReader) Verify(ctx context.Context, db *os.File) error {
	_, err := r.call(ctx, geoipUpdateSlot, OpVerifyGeoIP, struct{}{}, db)
	return err
}

// Lookup implements geoip.Reader.
func (r *GeoIPReader) Lookup(ctx context.Context, city, asn *os.File, addrs []netip.Addr) ([]geoip.Info, error) {
	if city == nil && asn == nil || len(addrs) > geoip.MaxLookupBatch {
		return nil, fmt.Errorf("invalid GeoIP lookup with %d addresses", len(addrs))
	}
	var files []*os.File
	for _, f := range []*os.File{city, asn} {
		if f != nil {
			files = append(files, f)
		}
	}
	return r.call(ctx, geoipLookupSlot, OpLookupGeoIP, GeoIPLookupArgs{City: city != nil, ASN: asn != nil, Addrs: addrs}, files...)
}

// call returns one checked answer for each address of a lookup.
func (r *GeoIPReader) call(ctx context.Context, slot int, op string, args any, files ...*os.File) ([]geoip.Info, error) {
	payload, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(r.lifetime, cancel)()
	lookup, _ := args.(GeoIPLookupArgs)
	var res GeoIPResult
	_, _, err = r.pool.Call(ctx, slot, workerproc.Frame{Op: op, Payload: payload}, files,
		func(reply workerproc.Frame, _ []*os.File) (bool, error) {
			// A slice would allocate an Info for every {} that fits in a
			// frame. Decode at most one batch, then compare the encoding
			// with exactly the requested count to catch extras and omissions.
			var wire struct {
				Infos   [geoip.MaxLookupBatch]geoip.Info `json:"infos"`
				Refused string                           `json:"refused"`
			}
			if json.Unmarshal(reply.Payload, &wire) != nil {
				return false, fmt.Errorf("invalid %s reply", op)
			}
			res = GeoIPResult{Refused: wire.Refused}
			if res.Refused == "" && len(lookup.Addrs) > 0 {
				res.Infos = wire.Infos[:len(lookup.Addrs)]
			}
			// Unmarshal alone accepts duplicate keys, other casing and nulls.
			canonical, _ := json.Marshal(res)
			if !bytes.Equal(reply.Payload, canonical) {
				return false, fmt.Errorf("noncanonical %s reply", op)
			}
			if res.Refused != "" {
				return false, checkText(res.Refused, maxIncomplete)
			}
			for i, info := range res.Infos {
				if !lookup.City && (info.Country != "" || info.CountryName != "" || info.City != "" || info.Network != "") {
					return false, fmt.Errorf("%s reply has location data without a location database", op)
				}
				if !lookup.ASN && (info.ASN != 0 || info.ASOrg != "") {
					return false, fmt.Errorf("%s reply has ASN data without a network database", op)
				}
				if wrong := geoip.CheckInfo(lookup.Addrs[i], info); wrong != nil {
					return false, fmt.Errorf("%s reply: %w", op, wrong)
				}
			}
			return false, nil
		})
	if workerproc.FailureReason(err) == workerproc.ReasonProtocol {
		return nil, remoteProtocolError{err}
	}
	if err != nil {
		return nil, err
	}
	if res.Refused != "" {
		return nil, fmt.Errorf("%w: %s", geoip.ErrRefused, res.Refused)
	}
	return res.Infos, nil
}

// Stop kills the workers and refuses later calls.
func (r *GeoIPReader) Stop() error {
	r.cancel()
	return r.pool.Stop()
}

// QueueStatuses publishes one requests row for the workers.
func (r *GeoIPReader) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	return r.pool.QueueStatuses(now)
}
