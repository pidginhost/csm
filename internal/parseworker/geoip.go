package parseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
)

// GeoIPUnpackArgs are the unpack_geoip arguments.
type GeoIPUnpackArgs struct {
	Edition string `json:"edition"`
}

// GeoIPResult is the reply to every GeoIP operation.
type GeoIPResult struct {
	Refused string `json:"refused,omitempty"`
}

// GeoIPSlots is the number of workers a GeoIPReader runs.
const GeoIPSlots = 1

const geoipUpdateSlot = 0

// geoipUpdateTimeout bounds unpacking or checking one database, on a slow
// disk too.
const geoipUpdateTimeout = 3 * time.Minute

// geoipLimits takes no descriptor back.
var geoipLimits = workerproc.Limits{MaxFrameBytes: 64 << 10}

// GeoIPFileSize is the LimitFSIZE the worker of slot needs.
func GeoIPFileSize(int) uint64 { return geoip.MaxDatabaseBytes }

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
		return workerproc.Config{
			Name:    "parse worker (geoip update)",
			Launch:  cfg.Launch(slot),
			Timeout: geoipUpdateTimeout,
			Limits:  geoipLimits,
			Log:     cfg.Log,
			OnJob:   cfg.OnJob,
			// A process that read a hostile archive must not get to vouch
			// for the database that came out of it.
			MaxJobs: 1,
		}
	}})
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &GeoIPReader{pool: pool, lifetime: lifetime, cancel: cancel}, nil
}

// Unpack implements geoip.Reader.
func (r *GeoIPReader) Unpack(ctx context.Context, archive, out *os.File, edition string) error {
	return r.call(ctx, geoipUpdateSlot, OpUnpackGeoIP, GeoIPUnpackArgs{Edition: edition}, archive, out)
}

// Verify implements geoip.Reader.
func (r *GeoIPReader) Verify(ctx context.Context, db *os.File) error {
	return r.call(ctx, geoipUpdateSlot, OpVerifyGeoIP, struct{}{}, db)
}

func (r *GeoIPReader) call(ctx context.Context, slot int, op string, args any, files ...*os.File) error {
	payload, err := json.Marshal(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(r.lifetime, cancel)()
	var res GeoIPResult
	_, _, err = r.pool.Call(ctx, slot, workerproc.Frame{Op: op, Payload: payload}, files,
		func(reply workerproc.Frame, _ []*os.File) (bool, error) {
			res = GeoIPResult{}
			if json.Unmarshal(reply.Payload, &res) != nil {
				return false, fmt.Errorf("invalid %s reply", op)
			}
			// Unmarshal alone accepts duplicate keys, other casing and nulls.
			canonical, _ := json.Marshal(res)
			if !bytes.Equal(reply.Payload, canonical) {
				return false, fmt.Errorf("noncanonical %s reply", op)
			}
			return false, checkText(res.Refused, maxIncomplete)
		})
	if workerproc.FailureReason(err) == workerproc.ReasonProtocol {
		return remoteProtocolError{err}
	}
	if err != nil {
		return err
	}
	if res.Refused != "" {
		return fmt.Errorf("%w: %s", geoip.ErrRefused, res.Refused)
	}
	return nil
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
