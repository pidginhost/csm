package daemon

import (
	"os"
	"strconv"
	"strings"
)

// The unexplained-root table is preallocated, so its size is fixed memory:
// about 2.5 MB at the floor and 20 MB at the ceiling.
const (
	rootTableFloor   = 32768
	rootTableCeiling = 262144
	rootTableUnknown = 65536
)

var rootTableLoadavg = "/proc/loadavg"

// rootTableSize sizes the table of threads allowed to hold root at four
// slots per thread on the host now, rounded up to a power of two. Root
// containers and JVMs take one slot per thread, and a boot-time start sees
// few threads, hence the margin and the floor.
func rootTableSize() uint32 {
	b, err := os.ReadFile(rootTableLoadavg)
	if err != nil {
		return rootTableUnknown
	}
	// The fourth field is running/total scheduling entities.
	fields := strings.Fields(string(b))
	if len(fields) < 4 {
		return rootTableUnknown
	}
	_, total, ok := strings.Cut(fields[3], "/")
	threads, err := strconv.ParseUint(total, 10, 32)
	if !ok || err != nil {
		return rootTableUnknown
	}
	size := uint32(rootTableFloor)
	for uint64(size) < 4*threads && size < rootTableCeiling {
		size <<= 1
	}
	return size
}
