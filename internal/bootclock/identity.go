package bootclock

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Origin identifies the kernel boot and the time namespace's offset
// from its boot clock. Linux applies that offset to process start ticks too.
type Origin struct {
	BootID string
	offset time.Duration
}

// Read returns the clock's origin and the elapsed time since the host boot.
func Read(root string, readFile func(string) ([]byte, error), sinceBoot func() (time.Duration, error)) (Origin, time.Duration, error) {
	origin, err := ReadOrigin(root, readFile)
	if err != nil {
		return Origin{}, 0, fmt.Errorf("reading the boot identity: %w", err)
	}
	local, err := sinceBoot()
	if err != nil {
		return Origin{}, 0, fmt.Errorf("reading the time since boot: %w", err)
	}
	since, err := origin.Uptime(local)
	return origin, since, err
}

func ReadOrigin(root string, readFile func(string) ([]byte, error)) (Origin, error) {
	data, err := readFile(filepath.Join(root, "sys/kernel/random/boot_id"))
	if err != nil {
		return Origin{}, err
	}
	o := Origin{BootID: strings.TrimSpace(string(data))}
	if !validID.MatchString(o.BootID) {
		return Origin{}, errors.New("invalid boot ID")
	}
	// The kernel fixes the offset for the lifetime of the namespace.
	// Unlike a namespace inode it still identifies the same clock when
	// a container is recreated. Older kernels have no time namespaces.
	data, err = readFile(filepath.Join(root, "self/timens_offsets"))
	if os.IsNotExist(err) {
		return o, nil
	}
	if err != nil {
		return Origin{}, err
	}
	o.offset, err = parseBootOffset(data)
	if err != nil {
		return Origin{}, err
	}
	return o, nil
}

func parseBootOffset(data []byte) (time.Duration, error) {
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "boottime" {
			continue
		}
		sec, secErr := strconv.ParseInt(fields[1], 10, 64)
		ns, nsErr := strconv.ParseInt(fields[2], 10, 64)
		if secErr != nil || nsErr != nil || ns < 0 || ns >= int64(time.Second) ||
			sec < math.MinInt64/int64(time.Second) || sec > (math.MaxInt64-ns)/int64(time.Second) {
			return 0, errors.New("invalid boot clock offset")
		}
		return time.Duration(sec)*time.Second + time.Duration(ns), nil
	}
	return 0, errors.New("missing boot clock offset")
}

// Uptime converts CLOCK_BOOTTIME to elapsed time on the host. A shell
// resetting the clock can be in a different namespace from the daemon.
func (o Origin) Uptime(local time.Duration) (time.Duration, error) {
	elapsed := local - o.offset
	if local < 0 || elapsed < 0 {
		return 0, errors.New("invalid host uptime")
	}
	return elapsed, nil
}

// TimeID distinguishes process ticks and checkpoints saved against a
// private clock from those on the host, including older unadjusted records.
func (o Origin) TimeID() string {
	if o.offset == 0 {
		return o.BootID
	}
	// The admission ledger stores a UUID. A name-based UUIDv8 keeps its
	// format and separates private clocks without changing host records.
	sum := sha256.Sum256([]byte(o.BootID + ":" + strconv.FormatInt(int64(o.offset), 10)))
	sum[6] = 0x80 | sum[6]&0x0f
	sum[8] = 0x80 | sum[8]&0x3f
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

var validID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
