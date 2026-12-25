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
