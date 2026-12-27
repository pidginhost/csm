package geoip

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateMMDBRejectsBrokenTree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.mmdb")
	writeTestMMDB(t, path)
	if err := validateMMDB(path); err != nil {
		t.Fatalf("valid database refused: %v", err)
	}
	damaged := bytes.Clone(minimalMMDB)
	damaged[0] = 0xff // left pointer outside the file, metadata intact
	if err := os.WriteFile(path, damaged, 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateMMDB(path); err == nil {
		t.Error("broken tree would suppress a download")
	}
}

func TestGeoIPUpdatePreservesOtherDownload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "GeoLite2-City.mmdb.tmp")
	if err := os.WriteFile(path, []byte("in progress"), 0600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write(buildFakeTarGz("GeoLite2-City"))
		}
	}))
	defer srv.Close()
	res := updateEditionWithURL(srv.Client(), dir, "", "", "GeoLite2-City", srv.URL)
	if res.Status != "updated" {
		t.Fatalf("update: %v", res.Err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "in progress" {
		t.Errorf("overwrote another update: %v", err)
	}
}
