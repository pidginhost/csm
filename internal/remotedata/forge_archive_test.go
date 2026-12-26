package remotedata

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// A compromised CDN or signing key could serve a small ZIP whose .yar entry
// decompresses to gigabytes (a zip bomb). forgeExtract must cap the
// decompressed read so installing rules cannot OOM the daemon.
func TestForgeExtractYarCapsDecompressedSize(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("rules.yar")
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("A"), 32*1024)
	for remaining := maxLargeReply + 1024*1024; remaining > 0; {
		n := len(chunk)
		if remaining < n {
			n = remaining
		}
		if _, err := w.Write(chunk[:n]); err != nil {
			t.Fatal(err)
		}
		remaining -= n
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := forgeExtract(buf.Bytes(), "rules.yar"); err == nil {
		t.Fatal("forgeExtract must reject a .yar entry exceeding the decompressed cap")
	}
}

func TestForgeExtractYarAcceptsNormalEntry(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("rules.yar")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("rule x { condition: true }\n")
	if _, werr := w.Write(body); werr != nil {
		t.Fatal(werr)
	}
	if cerr := zw.Close(); cerr != nil {
		t.Fatal(cerr)
	}

	got, err := forgeExtract(buf.Bytes(), "rules.yar")
	if err != nil {
		t.Fatalf("forgeExtract: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %q, want %q", got, body)
	}
}

func TestCountRules(t *testing.T) {
	input := []byte("rule A { condition: true }\nrule B { condition: true }\nprivate rule C { condition: true }\n// not a rule\n")
	got := countRules(input)
	if got != 3 {
		t.Errorf("countRules() = %d, want 3", got)
	}
}

func TestForgeExtractYarFindsAsset(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, createErr := zw.Create("packages/core/yara-rules-core.yar")
	if createErr != nil {
		t.Fatal(createErr)
	}
	ruleContent := []byte("rule core_rule_1 { condition: true }\n")
	if _, writeErr := f.Write(ruleContent); writeErr != nil {
		t.Fatal(writeErr)
	}
	if closeErr := zw.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}

	got, err := forgeExtract(buf.Bytes(), "packages/core/yara-rules-core.yar")
	if err != nil {
		t.Fatalf("forgeExtract: %v", err)
	}
	if !bytes.Equal(got, ruleContent) {
		t.Errorf("got %q, want %q", got, ruleContent)
	}
}

func TestForgeExtractYarAssetNotFound(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("other/path.yar")
	_, _ = f.Write([]byte("x"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	_, err := forgeExtract(buf.Bytes(), "packages/core/yara-rules-core.yar")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("err = %v, want not found", err)
	}
}

func TestForgeExtractYarInvalidZip(t *testing.T) {
	_, err := forgeExtract([]byte("not a zip"), "packages/core/yara-rules-core.yar")
	if err == nil {
		t.Fatal("invalid ZIP should error")
	}
}
