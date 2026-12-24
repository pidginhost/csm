package redisinfo

import (
	"fmt"
	"testing"
)

func FuzzInfoReply(f *testing.F) {
	f.Add("# Memory\r\nused_memory:1048576\r\nused_memory_human:1.00M\r\nmaxmemory:0\r\n", uint64(1), uint64(2))
	f.Add("# Keyspace\r\ndb0:keys=12,expires=3,avg_ttl=0\r\ndb1:keys=4,expires=0,avg_ttl=0\r\n", uint64(0), uint64(0))
	f.Add("db0:keys=9223372036854775808,expires=x\ndb1\ndb2:=,keys", uint64(1<<63), uint64(1))
	f.Add("used_memory:-1\nmaxmemory:", uint64(5), uint64(6))
	f.Add("", uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, raw string, used, limit uint64) {
		// Whatever comes before them, whole lines are read back exactly.
		gotUsed, gotLimit := parseMemoryInfo(fmt.Sprintf("%s\nused_memory:%d\r\nmaxmemory:%d\r\n", raw, used, limit))
		if gotUsed != used || gotLimit != limit {
			t.Fatalf("memory %d of %d, want %d of %d", gotUsed, gotLimit, used, limit)
		}

		before := parseKeyspaceStats(raw)
		after := parseKeyspaceStats(raw + "\ndb15:keys=7,expires=2,avg_ttl=9\r\n")
		if after.TotalKeys != before.TotalKeys+7 || after.TotalExpires != before.TotalExpires+2 {
			t.Fatalf("one more database changed %+v to %+v", before, after)
		}
		if keys := parseKeyspaceInfo(raw); keys != before.TotalKeys {
			t.Fatalf("%d keys, stats count %d", keys, before.TotalKeys)
		}
	})
}
