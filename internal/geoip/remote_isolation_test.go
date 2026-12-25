package geoip

import (
	"errors"
	"net/http"
	"testing"

	"github.com/pidginhost/csm/internal/remotedata"
)

func init() { remotedata.SetReader(remotedata.InProcess{}) }

// No RDAP reply is parsed in this process, and none is asked for in a form
// net/http would unpack here.
func TestRDAPReplyIsRefusedWithoutAWorker(t *testing.T) {
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
	swapGeoipTransport(t, rdapTransportFunc(func(req *http.Request) (*http.Response, error) {
		if got := req.Header.Get("Accept-Encoding"); got != "identity" {
			t.Errorf("asked for encoding %q", got)
		}
		return rdapResponse(req, http.StatusOK, `{"name":"EXAMPLE-NET"}`), nil
	}))
	info, err := fetchRDAP("192.0.2.1")
	if info != (Info{}) || !errors.Is(err, errRDAPLookupIncomplete) || !errors.Is(err, remotedata.ErrNoReader) {
		t.Errorf("%+v, %v", info, err)
	}
}

func TestRDAPMissingWorkerPreservesCache(t *testing.T) {
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
	swapGeoipTransport(t, rdapTransportFunc(func(req *http.Request) (*http.Response, error) {
		return rdapResponse(req, http.StatusOK, `{"name":"new"}`), nil
	}))
	const ip = "192.0.2.1"
	old := rdapCacheEntry{info: Info{RDAPName: "old"}}
	db := &DB{rdapTTL: map[string]rdapCacheEntry{ip: old}}
	db.LookupWithRDAP(ip)
	if got := db.rdapTTL[ip]; got != old {
		t.Errorf("RDAP cache overwritten: %+v", got)
	}
}
