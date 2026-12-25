package remotedata

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fixedReader answers every request with the same bytes, as a worker that
// lies would, and keeps what accept said.
type fixedReader struct {
	reply    string
	accepted error
}

func (r *fixedReader) Read(_ context.Context, _ Request, _ io.Reader, accept func([]byte) error) error {
	r.accepted = accept([]byte(r.reply))
	return r.accepted
}

func use(t *testing.T, r Reader) {
	t.Helper()
	SetReader(r)
	t.Cleanup(func() { SetReader(nil) })
}

func prefixes(t *testing.T, in ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, len(in))
	for i, s := range in {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func TestNothingIsParsedWithoutAReader(t *testing.T) {
	SetReader(nil)
	for name, read := range replies {
		body := strings.NewReader("192.0.2.0/24\n")
		if err := read(body); !errors.Is(err, ErrNoReader) {
			t.Errorf("%s: err = %v, want ErrNoReader", name, err)
		}
		if body.Len() != 13 {
			t.Errorf("%s: read the body without a reader", name)
		}
	}
}

func TestLists(t *testing.T) {
	use(t, InProcess{})
	ctx := context.Background()

	got, err := BotRanges(ctx, strings.NewReader(`{"prefixes":[{"ipv4Prefix":" 192.0.2.7/24 "},{"ipv6Prefix":"2001:DB8::/32"},{"ipv4Prefix":"x"},{}]}`))
	if want := prefixes(t, "192.0.2.7/24", "2001:db8::/32"); err != nil || !slices.Equal(got, want) {
		t.Errorf("bot ranges = %v, %v, want %v", got, err, want)
	}

	// Host bits and the IPv4-mapped form reach the caller, whose width rules
	// look at them.
	list := "# note\n\n192.0.2.0/24\nnot a range\n::ffff:192.0.2.1/64\n2001:db8::/32 trailing\n198.51.100.9\n"
	want := prefixes(t, "192.0.2.0/24", "::ffff:192.0.2.1/64")
	for name, read := range map[string]func(context.Context, io.Reader) ([]netip.Prefix, error){"cloudflare": CloudflareRanges, "country": CountryRanges} {
		if got, err = read(ctx, strings.NewReader(list)); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s = %v, %v, want %v", name, got, err, want)
		}
	}

	ips, nets, err := ThreatFeed(ctx, strings.NewReader("; head\n198.51.100.0/24 ; SBL1\n192.0.2.7 seen twice\n2001:DB8::1 # x\nfe80::1%eth0\n/\n;\n"))
	if err != nil || !slices.Equal(ips, []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::1")}) || !slices.Equal(nets, prefixes(t, "198.51.100.0/24")) {
		t.Errorf("feed = %v %v, %v", ips, nets, err)
	}
}

func TestReputationReplies(t *testing.T) {
	use(t, InProcess{})
	ctx := context.Background()

	abuse, err := AbuseIPDB(ctx, strings.NewReader(`{"data":{"abuseConfidenceScore":90,"usageType":"Data\u0007 Center","isp":"`+strings.Repeat("e", 5000)+`","totalReports":3}}`))
	if err != nil || abuse.Score != 90 || abuse.UsageType != "Data Center" || abuse.TotalReports != 3 || abuse.ISP != strings.Repeat("e", maxText) {
		t.Errorf("abuse = %+v, %v", abuse, err)
	}
	if abuse, err = AbuseIPDB(ctx, strings.NewReader(`{"errors":[{"detail":""}]}`)); err != nil || abuse.Error == "" {
		t.Errorf("an error without a detail was lost: %+v, %v", abuse, err)
	}
	if up, upErr := Upstream(ctx, strings.NewReader(`{"ip":"192.0.2.1","score":75,"source":"x","ttl_sec":60}`)); upErr != nil || up != (UpstreamReply{IP: "192.0.2.1", Score: 75, TTLSec: 60}) {
		t.Errorf("upstream = %+v, %v", up, upErr)
	}
	history := `[{"ip":"192.0.2.1","action":"reject"},{"ip":"192.0.2.1","action":"reject"},{"ip":"192.0.2.9","action":"no action"}]`
	listed, err := RspamdScore(ctx, "192.0.2.1", strings.NewReader(history))
	if err != nil || listed <= 0 {
		t.Errorf("rspamd score = %d, %v", listed, err)
	}
	if other, otherErr := RspamdScore(ctx, "192.0.2.9", strings.NewReader(history)); otherErr != nil || other >= listed {
		t.Errorf("score of another address = %d, %v", other, otherErr)
	}
	rdap, err := RDAP(ctx, strings.NewReader(`{"name":"NET\n1","country":"RO","entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Example"]]]}]}`))
	if err != nil || rdap != (RDAPReply{Name: "NET1", Country: "RO", Org: "Example"}) {
		t.Errorf("rdap = %+v, %v", rdap, err)
	}
}

func TestMalformedBodiesAreRefused(t *testing.T) {
	use(t, InProcess{})
	for _, kind := range []Kind{KindBotRanges, KindAbuseIPDB, KindUpstream, KindRspamd, KindRDAP} {
		if err := replies[kind](strings.NewReader(`{"data":`)); err == nil {
			t.Errorf("%s: a cut reply was accepted", kind)
		}
	}
}

func TestOversizedBodiesAreRefused(t *testing.T) {
	use(t, InProcess{})
	for _, kind := range Kinds() {
		if err := read(context.Background(), Request{Kind: kind}, endless{}, func([]byte) error { return nil }); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: err = %v, want ErrTooLarge", kind, err)
		}
	}
	// A body of exactly the limit is not too large.
	body := io.LimitReader(endless{}, MaxBody(KindCountry))
	if _, err := CountryRanges(context.Background(), body); err != nil {
		t.Errorf("body at the limit: %v", err)
	}
}

func TestLyingReplyIsRejected(t *testing.T) {
	list, feed, abuse := replies[KindCountry], replies[KindThreatFeed], replies[KindAbuseIPDB]
	upstream, rspamd, rdap := replies[KindUpstream], replies[KindRspamd], replies[KindRDAP]
	for name, tc := range map[string]struct {
		read  func(io.Reader) error
		reply string
	}{
		"range not canonical":  {list, "2001:DB8::/32\n"},
		"address in ranges":    {list, "192.0.2.1\n"},
		"comment in ranges":    {list, "# x\n"},
		"last line cut":        {list, "192.0.2.0/24\n198.51.100.0/2"},
		"zone in feed":         {feed, "fe80::1%eth0\n"},
		"text in feed":         {feed, "192.0.2.1 x\n"},
		"abuse score":          {abuse, `{"score":101}`},
		"abuse unknown field":  {abuse, `{"score":1,"more":1}`},
		"abuse control char":   {abuse, `{"score":1,"isp":"a\nb"}`},
		"abuse long text":      {abuse, `{"isp":"` + strings.Repeat("a", maxText+1) + `"}`},
		"abuse trailing value": {abuse, `{"score":1}{"score":2}`},
		"upstream long ip":     {upstream, `{"ip":"` + strings.Repeat("1", maxText+1) + `"}`},
		"rspamd score":         {rspamd, `{"score":-1}`},
		"rdap control char":    {rdap, `{"org":"a\u001bb"}`},
		"empty":                {rdap, ``},
	} {
		r := &fixedReader{reply: tc.reply}
		use(t, r)
		// accept has to fail, not only the call: that blames the worker.
		if err := tc.read(strings.NewReader("")); err == nil || r.accepted == nil {
			t.Errorf("%s: %q was accepted", name, tc.reply)
		}
	}
}

func TestPlainStopsTransparentDecompression(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	Plain(req)
	// net/http only adds gzip, and only unpacks, when the caller set none.
	if got := req.Header.Get("Accept-Encoding"); got != "identity" {
		t.Errorf("Accept-Encoding = %q", got)
	}
}

// InProcess exists for tests. Production code that installed it would parse
// remote replies as root again.
func TestInProcessIsUsedByTestsOnly(t *testing.T) {
	files := 0
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files++
			if strings.Contains(string(src), "remotedata.InProcess") {
				t.Errorf("%s uses remotedata.InProcess", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 500 {
		t.Errorf("only %d files checked", files)
	}
}

func TestPaddedPrefixLengthsKeepHostBits(t *testing.T) {
	use(t, InProcess{})
	input := "192.0.2.7/024\n2001:DB8::7/0032\n::ffff:192.0.2.7/095\n192.0.2.7/0+1\n192.0.2.7/\n"
	want := prefixes(t, "192.0.2.7/24", "2001:db8::7/32", "::ffff:192.0.2.7/95")
	got, err := CloudflareRanges(t.Context(), strings.NewReader(input))
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("ranges %v, %v, want %v", got, err, want)
	}
}

func TestRejectMalformedWorkerValues(t *testing.T) {
	for kind, cases := range map[Kind][]string{
		KindAbuseIPDB: {
			`{}`, `{"score":null}`, `{"score":1,"total_reports":-1}`,
			`{"score":1,"error":"failed"}`, `{"score":1,"isp":"bad\n","isp":"ok"}`,
		},
		KindUpstream: {`{"ip":"192.0.2.1"}`, `{"ip":"invalid","score":0}`},
		KindRspamd:   {`null`, `{"score":-1,"score":0}`},
		KindRDAP:     {`null`, `{"org":"\ud800"}`, "{\"org\":\"\xff\"}"},
	} {
		for _, data := range cases {
			r := &fixedReader{reply: data}
			use(t, r)
			if err := replies[kind](nil); err == nil || r.accepted == nil {
				t.Errorf("%s accepted %q", kind, data)
			}
		}
	}
}

func TestUpstreamNeverRepairsAnAddress(t *testing.T) {
	use(t, InProcess{})
	for _, raw := range []string{
		`{"ip":"192.0.2.\n1","score":75}`,
		`{"ip":"192.0.2.1","score":null}`,
		`{"ip":"192.0.2.1"}`,
	} {
		if got, err := Upstream(t.Context(), strings.NewReader(raw)); err == nil || got != (UpstreamReply{}) {
			t.Errorf("got %+v, %v for %q", got, err, raw)
		}
	}
}

func TestAbuseIPDBRequiresExplicitScore(t *testing.T) {
	use(t, InProcess{})
	for _, raw := range []string{`null`, `{}`, `{"data":{}}`, `{"data":{"abuseConfidenceScore":null}}`} {
		if got, err := AbuseIPDB(t.Context(), strings.NewReader(raw)); err == nil || got != (AbuseIPDBReply{}) {
			t.Errorf("missing score accepted for %q: %+v, %v", raw, got, err)
		}
	}
	if got, err := AbuseIPDB(t.Context(), strings.NewReader(`{"data":{"abuseConfidenceScore":0}}`)); err != nil || got.Score != 0 {
		t.Errorf("zero score: %+v, %v", got, err)
	}
}

func TestRemoteReplySizeTracksKind(t *testing.T) {
	for kind, size := range map[Kind]int{KindRDAP: 8192, KindCloudflare: 3 << 20} {
		r := &fixedReader{reply: strings.Repeat("x", size)}
		use(t, r)
		called := false
		err := read(t.Context(), Request{Kind: kind}, nil, func([]byte) error {
			called = true
			return nil
		})
		if called || !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s reached decoder: %t, %v", kind, called, err)
		}
	}
}

type detachingReader struct{}

func (detachingReader) Read(_ context.Context, _ Request, _ io.Reader, accept func([]byte) error) error {
	SetReader(nil)
	return accept([]byte("192.0.2.0/24\n"))
}

func TestDetachedReaderCannotSupplyLateReply(t *testing.T) {
	use(t, detachingReader{})
	got, err := CountryRanges(t.Context(), strings.NewReader(""))
	if !errors.Is(err, ErrNoReader) || len(got) != 0 {
		t.Errorf("stale reply: %v, %v", got, err)
	}
}
