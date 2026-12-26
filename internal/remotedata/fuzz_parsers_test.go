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
	f.Add([]byte(`{"version":7,"entries":[` + scoredEntryJSON + `]}`))
	f.Add([]byte(`{"from_version":7,"to_version":8,"added":[],"removed":["192.0.2.2"],"changed":[` + scoredEntryJSON + `]}`))
	f.Add([]byte("version: 2\nrules:\n  - name: a\n    patterns: [\"<?php\", !!binary /w==]\n    regex_pairs: [{first: a, second: b}]\n"))
	f.Add([]byte("rules: [{name: \"\\u2028 a\\x85\", patterns: []}]\n"))
	f.Add([]byte(`{"tag_name":"20260705"}`))
	f.Add(forgeZip(f, "rules.yar", []byte("rule a { condition: true }\nrule b { condition: true }\n")))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, kind := range Kinds() {
			reply, err := Parse(Request{Kind: kind, IP: "192.0.2.1", Asset: "rules.yar", Disabled: []string{"b"}}, bytes.NewReader(body))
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
	KindThreatFeed: func(r io.Reader) error { _, _, err := ThreatFeed(context.Background(), r); return err },
	KindAbuseIPDB:  func(r io.Reader) error { _, err := AbuseIPDB(context.Background(), r); return err },
	KindUpstream:   func(r io.Reader) error { _, err := Upstream(context.Background(), r); return err },
	KindRspamd: func(r io.Reader) error {
		_, err := RspamdScore(context.Background(), "192.0.2.1", r)
		return err
	},
	KindRDAP:       func(r io.Reader) error { _, err := RDAP(context.Background(), r); return err },
	KindScoredList: func(r io.Reader) error { _, err := ReadScoredList(context.Background(), r); return err },
	KindRules:      func(r io.Reader) error { _, err := Rules(context.Background(), r); return err },
	KindRelease:    func(r io.Reader) error { _, err := ReleaseTag(context.Background(), r); return err },
	KindForge: func(r io.Reader) error {
		_, _, err := ForgeRules(context.Background(), "rules.yar", []string{"b"}, r)
		return err
	},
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
	f.Add([]byte("7 0 0\n= 192.0.2.1 80 2026-01-02T03:04:05Z spam,bruteforce\n- 192.0.2.2\n"))
	f.Add([]byte(`{"version":1,"rules":[{"name":"a"}]}`))
	f.Add([]byte("1\nrule a { condition: true }\n"))
	f.Add([]byte(`{"tag":"v1"}`))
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
		list, listErr := ReadScoredList(ctx, nil)
		if n := len(list.Entries) + len(list.Added) + len(list.Changed) + len(list.Removed); listErr != nil && n != 0 || listErr == nil && n != bytes.Count(reply, []byte("\n"))-1 {
			t.Fatalf("%d list records from %q, %v", n, reply, listErr)
		}
		rules, rulesErr := Rules(ctx, nil)
		if (rulesErr == nil) != (len(rules.Rules) > 0) {
			t.Fatalf("%+v from %q, %v", rules, reply, rulesErr)
		}
		text, count, forgeErr := ForgeRules(ctx, "rules.yar", nil, nil)
		if forgeErr != nil && (text != nil || count != 0) || forgeErr == nil && !bytes.HasSuffix(reply, text) || count < 0 {
			t.Fatalf("%q, %d from %q, %v", text, count, reply, forgeErr)
		}
		tag, tagErr := ReleaseTag(ctx, nil)
		if (tagErr == nil) != (tag != "") || checkTexts(tag) != nil {
			t.Fatalf("tag %q from %q, %v", tag, reply, tagErr)
		}
	})
}

func FuzzForgeArchive(f *testing.F) {
	asset := "packages/core/yara-rules-core.yar"
	rules := []byte("rule a {\n  condition: true\n}\n")
	valid := forgeZip(f, asset, rules)
	f.Add(valid, rules)
	f.Add(valid[:len(valid)-8], []byte{})
	f.Add(bytes.Replace(valid, []byte("rule"), []byte("RULE"), 1), rules)
	f.Add(forgeZip(f, "../"+asset, rules), rules)
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, raw, content []byte) {
		if data, err := forgeExtract(raw, asset); err != nil && data != nil || len(data) > maxLargeReply {
			t.Fatalf("%d bytes with error %v", len(data), err)
		}
		if data, err := forgeExtract(forgeZip(t, asset, content), asset); err != nil || !bytes.Equal(data, content) {
			t.Fatalf("%q came back as %q: %v", content, data, err)
		}
	})
}
