package remotedata

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"testing"
	"time"
)

func FuzzRspamdHistory(f *testing.F) {
	f.Add([]byte(`[{"ip":"192.0.2.1","action":"reject","score":15.5,"unix_time":1777409000.5},{"ip":"192.0.2.1","action":"no action"}]`))
	f.Add([]byte(`{"rows":[{"sender_ip":"192.0.2.1","metric_action":"add header","score":"x"}],"history":[{"ip":7,"client_ip":"192.0.2.1"}]}`))
	f.Add([]byte(`[{"ip":"192.0.2.1","action":"spam","unix_time":1e300},null]`))
	f.Add([]byte(`[{"ip":"192.0.2.1"`))
	f.Add([]byte(`[1]`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		rows, err := decodeRspamdHistory(bytes.NewReader(data))
		if err != nil {
			if rows != nil {
				t.Fatalf("rows %+v with error %v", rows, err)
			}
			return
		}
		if score := scoreRspamdHistory(rows, "192.0.2.1", time.Unix(1777409000, 0)); score < 0 || score > 100 {
			t.Fatalf("score %d from %q", score, data)
		}
		// Every rspamd version names the list differently, or not at all.
		if !json.Valid(data) || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
			return
		}
		for _, name := range []string{"rows", "history", "data"} {
			wrapped, err := decodeRspamdHistory(bytes.NewReader([]byte(`{"` + name + `":` + string(data) + `}`)))
			if err != nil || !slices.Equal(wrapped, rows) {
				t.Fatalf("%q under %s gave %+v, want %+v: %v", data, name, wrapped, rows, err)
			}
		}
	})
}

// The daemon kills a worker whose reply it rejects, so no body may make an
// honest worker send one.
func FuzzParsedReplies(f *testing.F) {
	SetReader(InProcess{})
	f.Cleanup(func() { SetReader(nil) })
	f.Add([]byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"::ffff:192.0.2.1/64"}]}`))
	f.Add([]byte("192.0.2.0/24\n2001:DB8::1 x\n198.51.100.1 ; y\nfe80::1%a/64\r\n\xff/8"))
	f.Add([]byte(`{"data":{"abuseConfidenceScore":100,"isp":"a\u0000\ud800b"},"errors":[]}`))
	f.Add([]byte(`{"errors":[{"detail":"\u0085"}]}`))
	f.Add([]byte(`{"ip":"192.0.2.1\n","score":-5,"ttl_sec":-9} trailing`))
	f.Add([]byte(`{"name":"\u202e","entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn"],[[],1,2,3],["fn",{},"text",7],["fn",{},"text","Org"]]]}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, kind := range Kinds() {
			reply, err := Parse(Request{Kind: kind, IP: "192.0.2.1"}, bytes.NewReader(body))
			if err != nil {
				continue
			}
			use := replies[kind]
			if use == nil {
				t.Fatalf("no check for kind %s", kind)
			}
			if err := use(bytes.NewReader(body)); err != nil {
				t.Fatalf("%s: honest reply %q rejected: %v", kind, reply, err)
			}
		}
	})
}

var replies = map[Kind]func(io.Reader) error{
	KindBotRanges:  func(r io.Reader) error { _, err := BotRanges(context.Background(), r); return err },
	KindCloudflare: func(r io.Reader) error { _, err := CloudflareRanges(context.Background(), r); return err },
	KindCountry:    func(r io.Reader) error { _, err := CountryRanges(context.Background(), r); return err },
	KindThreatFeed: func(r io.Reader) error { _, _, err := ThreatFeed(context.Background(), r); return err },
	KindAbuseIPDB:  func(r io.Reader) error { _, err := AbuseIPDB(context.Background(), r); return err },
	KindUpstream:   func(r io.Reader) error { _, err := Upstream(context.Background(), r); return err },
	KindRspamd: func(r io.Reader) error {
		_, err := RspamdScore(context.Background(), "192.0.2.1", r)
		return err
	},
	KindRDAP: func(r io.Reader) error { _, err := RDAP(context.Background(), r); return err },
}

// Whatever a worker replies, only canonical and bounded records come back.
func FuzzWorkerReplies(f *testing.F) {
	f.Cleanup(func() { SetReader(nil) })
	f.Add([]byte("192.0.2.0/24\n2001:db8::1\n"))
	f.Add([]byte("192.0.2.0/24\n2001:DB8::1\n"))
	f.Add([]byte("fe80::1%eth0\n"))
	f.Add([]byte("192.0.2.0/24"))
	f.Add([]byte(`{"score":101}`))
	f.Add([]byte(`{"score":100,"isp":"a\u001b[2J"}`))
	f.Add([]byte(`{"ip":"192.0.2.1","score":-7} {}`))
	f.Add([]byte(`{"name":"NET","org":"Example","country":"RO"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, reply []byte) {
		SetReader(&fixedReader{reply: string(reply)})
		ctx := context.Background()
		addrs, nets, err := ThreatFeed(ctx, nil)
		if err != nil && (addrs != nil || nets != nil) || err == nil && len(addrs)+len(nets) != bytes.Count(reply, []byte("\n")) {
			t.Fatalf("%d addresses and %d ranges from %q, %v", len(addrs), len(nets), reply, err)
		}
		for _, addr := range addrs {
			if !bytes.Contains(reply, []byte(addr.String()+"\n")) || addr.Zone() != "" {
				t.Fatalf("address %v from %q", addr, reply)
			}
		}
		for _, net := range nets {
			if !bytes.Contains(reply, []byte(net.String()+"\n")) {
				t.Fatalf("range %v from %q", net, reply)
			}
		}
		abuse, err := AbuseIPDB(ctx, nil)
		if err != nil && abuse != (AbuseIPDBReply{}) || abuse.Score < 0 || abuse.Score > 100 || checkTexts(abuse.ISP, abuse.UsageType, abuse.Error) != nil {
			t.Fatalf("%+v from %q, %v", abuse, reply, err)
		}
		if score, err := RspamdScore(ctx, "192.0.2.1", nil); score < 0 || score > 100 || err != nil && score != 0 {
			t.Fatalf("score %d from %q, %v", score, reply, err)
		}
		if up, err := Upstream(ctx, nil); err != nil && up != (UpstreamReply{}) || checkTexts(up.IP) != nil {
			t.Fatalf("%+v from %q, %v", up, reply, err)
		}
		if rdap, err := RDAP(ctx, nil); err != nil && rdap != (RDAPReply{}) || checkTexts(rdap.Name, rdap.Country, rdap.Org) != nil {
			t.Fatalf("%+v from %q, %v", rdap, reply, err)
		}
	})
}
