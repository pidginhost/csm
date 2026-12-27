package centralproto

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// serverSpecDigest pins the spec and vectors to the copy the central service
// published at csm-abuse-db 4a1e7ad. The wire format is fixed there; a
// change here is a change to the protocol, not to CSM.
const serverSpecDigest = "f4100ee7526d6976ddff3470302438567df06b1214bdf0c33f77dd7b5c7b5929"

var docsSrc = filepath.Join("..", "..", "docs", "src")

func TestSpecCopyMatchesServer(t *testing.T) {
	vectors, err := filepath.Glob(filepath.Join(docsSrc, "protocol", "vectors", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(vectors)
	paths := append([]string{filepath.Join(docsSrc, "protocol-v2.md")}, vectors...)
	if len(paths) != 37 {
		t.Fatalf("got %d spec files, want 37", len(paths))
	}
	h := sha256.New()
	for _, p := range paths {
		rel, err := filepath.Rel(docsSrc, p)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		h.Write([]byte(filepath.ToSlash(rel) + "\n"))
		h.Write(data)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != serverSpecDigest {
		t.Fatalf("spec copy digest %s, want %s: the copied spec or vectors were edited", got, serverSpecDigest)
	}
}
