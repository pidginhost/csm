package parseworker

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/phar/phartest"
)

func TestPharReplyUsesArchiveUnpackBudget(t *testing.T) {
	const size = 100
	part := phar.Part{Label: `member "one"`, End: size, Unpacked: make([]byte, pharSpare+10*size+1)}
	for _, complete := range []bool{false, true} {
		if _, err := readParts(partsOf(part), size, complete); err == nil {
			t.Errorf("accepted more than the archive budget, complete %v", complete)
		}
	}
}

func TestSplitPharLargeReply(t *testing.T) {
	members := make([]phartest.Member, phar.MaxMembers)
	for i := range members {
		members[i] = phartest.Member{Name: strings.Repeat("\xff", 201) + strconv.Itoa(i), Data: "x"}
	}
	last := &members[len(members)-1]
	last.Data, last.Gzip = strings.Repeat("x", phar.MaxUnpacked), true
	data := phartest.Archive{Members: members}.Bytes()
	parts, ok := testLister(t, "").SplitPhar(data)
	if !ok || len(parts) != phar.MaxMembers+3 {
		t.Fatalf("complete %v, got %d parts", ok, len(parts))
	}
	got := parts[len(parts)-2]
	if !strings.HasSuffix(last.Name, got.MemberName()) || got.MemberName() == "" || len(got.Unpacked) != phar.MaxUnpacked || bytes.Count(got.Unpacked, []byte("x")) != phar.MaxUnpacked || parts[len(parts)-1].End != len(data) {
		t.Fatalf("last member %q, got %d bytes", got.Label, len(got.Unpacked))
	}
}

func TestPharReplyNameWithNULRequiresWholeScan(t *testing.T) {
	parts, ok := phar.Split(phartest.Vendored(false), pharSpare)
	if !ok {
		t.Fatal("expected a complete archive")
	}
	parts[2].Label = `member "one\x00two"`
	if validPartLabels(parts, true) || !validPartLabels(parts, false) {
		t.Fatal("a name containing NUL is only valid for a partial split")
	}
}
