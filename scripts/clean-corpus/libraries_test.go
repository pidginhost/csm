package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/corpusgate"
)

func TestLibraryModeRejectsCMSMetadata(t *testing.T) {
	ct := installCountingTransport(t)
	cache := t.TempDir()
	source := fixtureSource(t, cache, "app", "")
	library, err := json.Marshal(corpusgate.LibraryManifest{Version: corpusgate.LibraryManifestVersion, Sources: []corpusgate.Source{source}})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"legacy CMS":     mustJSON(t, corpusgate.Manifest{Version: 1, Sources: []corpusgate.Source{source}}),
		"trailing value": append(library, []byte(`{}`)...),
		"mixed versions": append([]byte(`{"version":2,`), library[1:]...),
		"pending":        append([]byte(`{"pending":[],`), library[1:]...),
		"empty cms":      bytes.Replace(library, []byte(`"id":`), []byte(`"cms":"","id":`), 1),
		"null cms":       bytes.Replace(library, []byte(`"id":`), []byte(`"cms":null,"id":`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "input.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := runLibraries(path, cache, filepath.Join(dir, "dest"), filepath.Join(dir, "out"), io.Discard); err == nil {
				t.Error("accepted a CMS manifest or CMS fields in library mode")
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || ct.n.Load() != 0 {
				t.Fatalf("invalid input had side effects: files=%v requests=%d err=%v", files, ct.n.Load(), err)
			}
		})
	}
}

func TestAlternatingManifestsReuseBothCaches(t *testing.T) {
	ct := installCountingTransport(t)
	cache, out := t.TempDir(), t.TempDir()
	app := fixtureSource(t, cache, "app", "wordpress")
	lib := fixtureSource(t, cache, "lib", "")
	cms := writeManifest(t, corpusgate.Manifest{Version: corpusgate.ManifestVersion, Sources: []corpusgate.Source{app},
		Pending: []corpusgate.PendingCMS{{CMS: "joomla", Reason: "x"}, {CMS: "drupal", Reason: "x"}, {CMS: "opencart", Reason: "x"}, {CMS: "magento", Reason: "x"}, {CMS: "prestashop", Reason: "x"}}})
	libraries := filepath.Join(t.TempDir(), "libraries.json")
	if err := corpusgate.WriteJSON(libraries, corpusgate.LibraryManifest{Version: corpusgate.LibraryManifestVersion, Sources: []corpusgate.Source{lib}}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err := run(cms, cache, filepath.Join(t.TempDir(), "cms"), out, io.Discard); err != nil {
			t.Errorf("CMS pass %d: %v", i, err)
		}
		if err := runLibraries(libraries, cache, filepath.Join(t.TempDir(), "libraries"), out, io.Discard); err != nil {
			t.Errorf("library pass %d: %v", i, err)
		}
		if i == 0 {
			for _, s := range []corpusgate.Source{app, lib} {
				if err := os.Remove(filepath.Join(cache, s.ID+"-"+s.SHA256+".zip")); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if ct.n.Load() != 0 {
		t.Errorf("preparing one manifest evicted the other's archives: %d downloads", ct.n.Load())
	}
}
