package phptaint

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// testdata/php-decode.jsonl holds what PHP 8.4.29 returned for each input.
// A null result means PHP rejected it.
type phpDecodeCase struct {
	Op  string
	In  []byte
	Opt *int
	Out *[]byte
}

func (c phpDecodeCase) run() ([]byte, error) {
	if quote, ok := strings.CutPrefix(c.Op, "escape"); ok {
		var q byte
		if quote != "" {
			q = quote[0]
		}
		out, valid := unescape(c.In, q)
		if !valid {
			return nil, errNotDecoded
		}
		return out, nil
	}
	option := 0
	if c.Opt != nil {
		option = *c.Opt
	}
	return stringDecoders[c.Op].run(c.In, option, maxDecodedBytes)
}

func eachDecodeCase(t testing.TB, path string, visit func(phpDecodeCase)) (count int) {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- test data
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var c phpDecodeCase
		if err := json.Unmarshal(lines.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		visit(c)
		count++
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestDecodingMatchesPHP(t *testing.T) {
	ops := map[string]bool{}
	failed := 0
	count := eachDecodeCase(t, "testdata/php-decode.jsonl", func(c phpDecodeCase) {
		ops[c.Op] = true
		got, err := c.run()
		if errors.Is(err, errMaybeDecoded) {
			if c.Out == nil {
				got = nil
			} else {
				err = nil
			}
		}
		if (err != nil) != (c.Out == nil) || err == nil && !bytes.Equal(got, *c.Out) {
			if failed++; failed <= 20 {
				t.Errorf("%s(%.120q, %v) = %.120q, %v; PHP: %.120q", c.Op, c.In, c.Opt, got, err, c.Out)
			}
		}
	})
	for name := range stringDecoders {
		if !ops[name] {
			t.Errorf("no saved result for %s", name)
		}
	}
	if count < 200 || failed > 0 {
		t.Errorf("%d cases, %d differ", count, failed)
	}
}

func TestDecodeOutputIsBounded(t *testing.T) {
	var packed bytes.Buffer
	w, err := flate.NewWriter(&packed, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(bytes.Repeat([]byte("a"), 101)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"urldecode": strings.Repeat("a", 101), "strrev": strings.Repeat("a", 101),
		"base64_decode": strings.Repeat("YWFh", 34), "hex2bin": strings.Repeat("61", 101),
		"gzinflate": packed.String(),
	} {
		if out, err := stringDecoders[name].run([]byte(text), 0, 100); !errors.Is(err, errDecodeOutput) {
			t.Errorf("%s: %d bytes, %v", name, len(out), err)
		}
	}
}

func FuzzStringDecoders(f *testing.F) {
	names := slices.Sorted(maps.Keys(stringDecoders))
	eachDecodeCase(f, "testdata/php-decode.jsonl", func(c phpDecodeCase) {
		if i := slices.Index(names, c.Op); i >= 0 {
			f.Add(uint8(i), 0, c.In) // #nosec G115 -- nine names
		}
	})
	f.Fuzz(func(t *testing.T, op uint8, option int, in []byte) {
		const limit = 512
		name := names[int(op)%len(names)]
		if option < 0 {
			option = 0 // the caller refuses these
		}
		before := bytes.Clone(in)
		out, err := stringDecoders[name].run(in, option, limit)
		if len(out) > limit || out != nil && err != nil && !errors.Is(err, errMaybeDecoded) {
			t.Errorf("%s: %d bytes, %v", name, len(out), err)
		}
		if err != nil && !errors.Is(err, errNotDecoded) && !errors.Is(err, errDecodeOutput) && !errors.Is(err, errMaybeDecoded) {
			t.Errorf("%s: unexpected error %v", name, err)
		}
		if !bytes.Equal(before, in) {
			t.Errorf("%s changed its input", name)
		}
	})
}

func FuzzUnescape(f *testing.F) {
	for _, seed := range []string{`\x68ttp`, `\150\u{1F600}`, `\\\'\"\$`, `\`, `\u{`, `\u{110000}`, `\400`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		before := bytes.Clone(in)
		for _, quote := range []byte{'"', '\'', 0} {
			out, ok := unescape(in, quote)
			if len(out) > len(in) || !ok && out != nil {
				t.Errorf("quote %q: %d bytes from %d, %t", quote, len(out), len(in), ok)
			}
			if ok && !bytes.ContainsRune(in, '\\') && !bytes.Equal(out, in) {
				t.Errorf("quote %q changed text without escapes", quote)
			}
		}
		if !bytes.Equal(before, in) {
			t.Error("input changed")
		}
	})
}
