package parseworker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/geoip/geoiptest"
	"github.com/pidginhost/csm/internal/workerproc"
)

func readCountries(t *testing.T, db *os.File, codes []string, env ...string) (geoip.CountryRanges, error) {
	t.Helper()
	return ReadCountryRanges(context.Background(), ListerConfig{Launch: workerproc.ExecLauncher(os.Args[0],
		[]string{"-test.run=^TestCountryWorkerHelper$"}, append(os.Environ(), append([]string{"CSM_TEST_COUNTRY_WORKER=1"}, env...)...))}, db, codes)
}

// TestCountryWorkerHelper is not a real test: it is the worker process.
func TestCountryWorkerHelper(t *testing.T) {
	if os.Getenv("CSM_TEST_COUNTRY_WORKER") != "1" {
		return
	}
	conn, err := workerproc.ChildConn()
	if err != nil {
		os.Exit(2)
	}
	if mode := os.Getenv("CSM_TEST_COUNTRY_MODE"); mode != "" {
		err = workerproc.Serve(context.Background(), conn, Limits, lyingCountryHandler(mode, os.Getenv("CSM_TEST_COUNTRY_LIE")))
	} else {
		err = Serve(context.Background(), conn)
	}
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func lyingCountryHandler(mode, lie string) workerproc.Handler {
	return func(_ context.Context, req workerproc.Frame, _ []*os.File) (workerproc.Frame, []*os.File) {
		if req.Op == workerproc.OpHello {
			return workerproc.HelloReply(ProtocolVersion), nil
		}
		ok := workerproc.Frame{Payload: json.RawMessage(`{"built":1790000000}`)}
		switch mode {
		case "unsealed":
			return ok, []*os.File{memfdWithSeals([]byte(lie), 0)}
		case "no descriptor":
			return ok, nil
		case "refused with data":
			return workerproc.Frame{Payload: json.RawMessage(`{"refused":"x"}`)}, []*os.File{memfdWithSeals([]byte(lie), unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)}
		case "control text":
			return workerproc.Frame{Payload: json.RawMessage(`{"refused":"\u001b[2J"}`)}, nil
		case "unknown field":
			return workerproc.Frame{Payload: json.RawMessage(`{"built":1,"more":1}`)}, []*os.File{memfdWith([]byte(lie))}
		default:
			return ok, []*os.File{memfdWith([]byte(lie))}
		}
	}
}

func TestReadCountryRangesInWorker(t *testing.T) {
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}, "DE": {"198.51.100.0/24"}})
	got, err := readCountries(t, feedFile(t, db), []string{"RO", "FR"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Ranges) != 1 || len(got.Ranges["RO"]) != 2 || got.Built.Unix() != 1_790_000_000 {
		t.Errorf("got %+v", got)
	}
	for name, data := range map[string][]byte{"empty": nil, "junk": []byte("junk"), "cut": db[:len(db)/2]} {
		if _, err := readCountries(t, feedFile(t, data), []string{"RO"}); err == nil || errors.Is(err, workerproc.ErrWorkerFailed) ||
			!strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: err = %v, want a refusal that is not a worker failure", name, err)
		}
	}
}

func TestReadCountryRangesRefusesALyingWorker(t *testing.T) {
	const good = "RO 192.0.2.0/24\n"
	for mode, lie := range map[string]string{
		"unsealed": good, "no descriptor": good, "refused with data": good, "control text": good, "unknown field": good,
		"other country": "DE 192.0.2.0/24\n", "everything": "RO 0.0.0.0/0\n", "cut": good[:len(good)-1],
	} {
		t.Run(mode, func(t *testing.T) {
			_, err := readCountries(t, feedFile(t, []byte("x")), []string{"RO"}, "CSM_TEST_COUNTRY_MODE="+mode, "CSM_TEST_COUNTRY_LIE="+lie)
			if !errors.Is(err, workerproc.ErrWorkerFailed) {
				t.Errorf("err = %v, want ErrWorkerFailed", err)
			}
		})
	}
}
