package phar

import (
	"bytes"
	"crypto/md5"  // #nosec G501 -- PHP archive format compatibility.
	"crypto/sha1" // #nosec G505 -- PHP 7 writes SHA-1 by default.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/phar/phartest"
)

func TestSplitChecksEachArchiveDigest(t *testing.T) {
	body := phartest.Archive{Members: []phartest.Member{{Name: "one", Data: "hello", Gzip: true}}}.Bytes()
	body = body[:len(body)-sha256.Size-8]
	for i, h := range []hash.Hash{md5.New(), sha1.New(), sha256.New(), sha512.New()} { // #nosec G401 -- format identifiers are fixed by PHP.
		_, _ = h.Write(body)
		data := binary.LittleEndian.AppendUint32(h.Sum(bytes.Clone(body)), uint32(i+1)) // #nosec G115 -- four digest types.
		data = append(data, "GBMB"...)
		for _, good := range []bool{true, false} {
			parts, ok := Split(data, 0)
			if ok != good || len(parts) != 4 || string(parts[2].Unpacked) != "hello" || parts[3].Label != "signature" || parts[3].Start != len(body) {
				t.Errorf("digest %d, good %v: complete %v, parts %q", i+1, good, ok, labels(parts))
			}
			data[len(body)] ^= 1
		}
	}
}

func TestSplitKeepsUnverifiedSignature(t *testing.T) {
	data := phartest.Archive{Key: "test signature", Members: []phartest.Member{{Name: "a", Data: "text"}}}.Bytes()
	parts, ok := Split(data, 0)
	if ok || len(parts) != 4 || parts[3].Label != "signature" {
		t.Fatalf("complete %v, parts %q", ok, labels(parts))
	}
}

func TestSplitRequiresTheSameHaltPosition(t *testing.T) {
	data := phartest.Archive{Stub: "<?php __halt_compiler();\n__HALT_COMPILER(); ?>\n", Members: []phartest.Member{{Name: "a", Data: "text"}}}.Bytes()
	parts, ok := Split(data, 0)
	if ok || len(parts) != 4 || parts[2].MemberName() != "a" {
		t.Fatalf("complete %v, parts %q", ok, labels(parts))
	}
}

func TestSplitExpiredBeforeStub(t *testing.T) {
	parts, ok := split(phartest.Vendored(false), 0, time.Now().Add(-time.Second))
	if ok || len(parts) != 0 {
		t.Fatalf("parsed the stub and list after expiry: %q, complete %v", labels(parts), ok)
	}
}

func TestSplitMarksShortenedNames(t *testing.T) {
	name := strings.Repeat("x", maxLabel) + "/one.js"
	data := phartest.Archive{Members: []phartest.Member{{Name: name, Data: "text"}}}.Bytes()
	parts, ok := Split(data, 0)
	if !ok || len(parts) != 4 || !strings.HasPrefix(parts[2].Label, "member ...") || !strings.HasSuffix(parts[2].MemberName(), "/one.js") || !ValidLabel(parts[2].Label) {
		t.Fatalf("complete %v, parts %q", ok, labels(parts))
	}
}

func TestSplitKeepsReadableBytesOnSizeMismatch(t *testing.T) {
	const text = "the whole contents of a packed file"
	data := phartest.Archive{Members: []phartest.Member{
		{Name: "one", Data: text, SizeDelta: -8, Gzip: true},
		{Name: "two", Data: "second", Gzip: true},
	}}.Bytes()
	parts, ok := Split(data, 0)
	if ok || len(parts) != 5 || string(parts[2].Unpacked) != text || string(parts[3].Unpacked) != "second" {
		t.Fatalf("complete %v, parts %+v", ok, parts)
	}
}

func TestSplitNeedsPHPInterpreter(t *testing.T) {
	for line, want := range map[string]bool{
		"#!/usr/bin/env php":                       true,
		"#!/usr/bin/env -S php -d memory_limit=-1": true,
		"#!/usr/local/bin/ea-php82":                true,
		"#!/usr/local/bin/not-php82":               false,
		"#!/usr/bin/php8.2 -q":                     true,
		"#!/bin/sh php":                            false,
		"#!/usr/bin/phpunit":                       false,
	} {
		data := phartest.Archive{Stub: line + "\n" + phartest.Stub, Members: []phartest.Member{{Name: "one", Data: "text"}}}.Bytes()
		if parts, ok := Split(data, 0); ok != want || len(parts) != 4 {
			t.Errorf("%s: complete %v, parts %q", line, ok, labels(parts))
		}
	}
}

func TestMetadataNeedsOneWholeArchive(t *testing.T) {
	const meta = `O:4:"Tool":0:{}`
	a := phartest.Archive{Stub: "GIF89a<?php __HALT_COMPILER(); ?>\r\n", Meta: meta, Members: []phartest.Member{{Name: "one", Data: meta}}, Unsigned: true, Flags: flagSigned}
	body := a.Bytes()
	sign := func(kind uint32, sum []byte) []byte {
		out := append(bytes.Clone(body), sum...)
		return append(binary.LittleEndian.AppendUint32(out, kind), "GBMB"...)
	}
	md5Sum, sha1Sum, sha256Sum, sha512Sum := md5.Sum(body), sha1.Sum(body), sha256.Sum256(body), sha512.Sum512(body)
	good := map[string][]byte{
		"MD5": sign(1, md5Sum[:]), "SHA-1": sign(2, sha1Sum[:]), "SHA-256": sign(3, sha256Sum[:]), "SHA-512": sign(4, sha512Sum[:]),
	}
	for name, data := range good {
		if got := string(Metadata(data)); got != meta {
			t.Errorf("%s: metadata %q", name, got)
		}
		changed := bytes.Clone(data)
		changed[2] ^= 1
		for what, bad := range map[string][]byte{
			"after a message": append([]byte("Subject: sample\n\n"), data...),
			"before a backup": append(bytes.Clone(data), "more"...),
			"changed":         changed,
			"cut":             data[:len(data)-1],
		} {
			if got := Metadata(bad); got != nil {
				t.Errorf("%s, %s: metadata %q", name, what, got)
			}
		}
	}
	// A damaged list of members must not hide the metadata.
	for name, change := range map[string]func(*phartest.Archive){
		"padding": func(a *phartest.Archive) { a.Extra = "padding" },
		"length": func(a *phartest.Archive) {
			a.Members = []phartest.Member{{Name: "one", Data: "x", StoredDelta: 1 << 20}}
		},
		"too many": func(a *phartest.Archive) { a.Members = slices.Repeat([]phartest.Member{{Name: "one"}}, MaxMembers+1) },
		"packed nonsense": func(a *phartest.Archive) {
			a.Members = []phartest.Member{{Name: "one", Data: "x", Gzip: true, Stored: []byte("?")}}
		},
	} {
		damaged := a
		damaged.Unsigned, damaged.Flags = false, 0
		change(&damaged)
		if got := string(Metadata(damaged.Bytes())); got != meta {
			t.Errorf("%s: metadata %q", name, got)
		}
	}
	a.Unsigned, a.Flags, a.Key = false, 0, "0123456789abcdef"
	if got := Metadata(a.Bytes()); got != nil {
		t.Errorf("OpenSSL signature: metadata %q", got)
	}
}
