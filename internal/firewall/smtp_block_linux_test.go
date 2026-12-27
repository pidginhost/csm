//go:build linux

package firewall

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
)

func smtpAcceptRuleExprsForTest(port int, uid uint32) []expr.Any {
	exprs := smtpDropRuleExprsForTest(port)
	return append(exprs[:len(exprs)-1],
		&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(uid)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	)
}

func establishedAcceptForTest() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{
			SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED),
			Xor:  binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

func withSMTPUsers(t *testing.T, table map[string]string) {
	t.Helper()
	prev := smtpAllowlistLookupUser
	smtpAllowlistLookupUser = fixtureLookupUser(t, table)
	t.Cleanup(func() { smtpAllowlistLookupUser = prev })
}

func messagesContaining(msgs []netlink.Message, needle []byte) int {
	n := 0
	for _, msg := range msgs {
		if bytes.Contains(msg.Data, needle) {
			n++
		}
	}
	return n
}

// smtp_block restricts mail the same way whether or not an outbound port
// list is set: listed users first, then a drop for everyone else, with
// loopback and open connections decided before it.
func TestSMTPBlockAppliesWithoutAPortList(t *testing.T) {
	withSMTPUsers(t, map[string]string{"mailnull": "47", "relay": "990"})
	established := captureOutputRuleData(t, establishedAcceptForTest())
	loopback := captureOutputRuleData(t, loopbackAcceptForTest())
	v6Bypass := captureOutputRuleData(t, familyBypassRuleExprs(10))

	for _, tc := range []struct {
		name string
		cfg  FirewallConfig
		open bool
	}{
		{"port list", FirewallConfig{TCPOut: []int{443}}, false},
		{"no port list", FirewallConfig{}, true},
		{"no port list, IPv6 managed", FirewallConfig{IPv6: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.SMTPBlock, tc.cfg.SMTPPorts, tc.cfg.SMTPAllowUsers = true, []int{25, 587}, []string{"relay"}
			msgs := buildOutputChainForTest(t, &tc.cfg)
			before := max(outputRuleIndex(msgs, established), outputRuleIndex(msgs, loopback))
			if outputRuleIndex(msgs, established) < 0 || outputRuleIndex(msgs, loopback) < 0 {
				t.Fatal("open connections or loopback have no accept ahead of the mail ports")
			}
			bypass := outputRuleIndex(msgs, v6Bypass)
			if (bypass >= 0) == tc.cfg.IPv6 {
				t.Fatalf("IPv6 bypass at %d with ipv6=%v", bypass, tc.cfg.IPv6)
			}
			before = max(before, bypass)
			for _, port := range tc.cfg.SMTPPorts {
				drop := outputRuleIndex(msgs, captureOutputRuleData(t, smtpDropRuleExprsForTest(port)))
				if drop < 0 {
					t.Fatalf("port %d is not restricted", port)
				}
				for _, uid := range []uint32{0, 47, 990} {
					accept := outputRuleIndex(msgs, captureOutputRuleData(t, smtpAcceptRuleExprsForTest(port, uid)))
					if accept <= before || accept >= drop {
						t.Errorf("port %d uid %d accept=%d, want between %d and the drop at %d", port, uid, accept, before, drop)
					}
				}
			}
			// Everything else on an open host stays open.
			if rejects := messagesContaining(msgs, []byte("reject\x00")); (rejects == 0) != tc.open {
				t.Errorf("%d reject rules with open output=%v", rejects, tc.open)
			}
		})
	}
}

func TestOpenOutputWithoutSMTPBlockStaysEmpty(t *testing.T) {
	for _, cfg := range []*FirewallConfig{{SMTPPorts: []int{25}}, {SMTPBlock: true}} {
		msgs := buildOutputChainForTest(t, cfg)
		if n := messagesContaining(msgs, []byte("immediate\x00")); n != 0 {
			t.Errorf("cfg %+v renders %d rules on an open output chain, want none", cfg, n)
		}
	}
}

const smtpRestrictedListing = `table inet csm {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 23 drop
	}

	chain output {
		type filter hook output priority filter; policy accept;
		ct state established,related accept
		oifname "lo" accept
		meta nfproto ipv6 accept
		tcp dport 25 meta skuid 0 accept
		tcp dport 25 meta skuid 47 accept
		tcp dport 25 drop
		tcp dport 587 meta skuid 0 accept
		tcp dport 587 meta skuid 47 accept
		tcp dport 587 drop
	}
}
`

// The reported restriction is the kernel's: it survives a rollback to rules
// that restrict mail, and ends when the live rules stop matching.
func TestSMTPRestrictionFollowsTheLiveRules(t *testing.T) {
	want := &SMTPRestriction{Ports: []int{25, 587}, UIDs: []uint32{0, 47}}
	live := smtpRestrictedListing
	e := &Engine{cfg: &FirewallConfig{}, appliedRuleset: live, readRuleset: func() (string, error) { return live, nil }}
	if got := e.SMTPRestriction(); !reflect.DeepEqual(got, want) {
		t.Fatalf("restriction = %+v, want %+v", got, want)
	}
	managed := strings.Replace(smtpRestrictedListing, "\t\tmeta nfproto ipv6 accept\n", "", 1)
	live, e.appliedRuleset = managed, managed
	if got := e.SMTPRestriction(); got == nil || !got.IPv6 {
		t.Fatalf("restriction with managed IPv6 = %+v, want IPv6 covered", got)
	}
	live = strings.Replace(managed, "\t\tct state", "\t\taccept\n\t\tct state", 1)
	if got := e.SMTPRestriction(); got != nil {
		t.Fatalf("rules changed outside CSM still reported as in force: %+v", got)
	}
	open, _, _ := strings.Cut(managed, "\t\ttcp dport 25 ")
	open += "\t}\n}\n"
	live, e.appliedRuleset = open, open
	e.cfg.SMTPBlock, e.cfg.SMTPPorts = true, []int{25}
	if got := e.SMTPRestriction(); got != nil {
		t.Fatalf("an unapplied setting is reported as in force: %+v", got)
	}
	e.appliedRuleset = ""
	if got := e.SMTPRestriction(); got != nil {
		t.Fatalf("unverified rules reported as in force: %+v", got)
	}
}

func TestSMTPRestrictionRequiresConsistentPortRules(t *testing.T) {
	for name, rules := range map[string]string{
		"no output hook":  strings.Replace(smtpRestrictedListing, "\t\ttype filter hook output priority filter; policy accept;\n", "", 1),
		"missing drop":    strings.Replace(smtpRestrictedListing, "\t\ttcp dport 587 drop\n", "", 1),
		"incomplete":      strings.Split(smtpRestrictedListing, "tcp dport 587 drop")[0],
		"different users": strings.Replace(smtpRestrictedListing, "587 meta skuid 47", "587 meta skuid 48", 1),
		"wrong order":     strings.Replace(smtpRestrictedListing, "tcp dport 25 meta skuid 0 accept", "tcp dport 25 drop", 1),
		"early accept":    strings.Replace(smtpRestrictedListing, "ct state", "accept\n\t\tct state", 1),
	} {
		if got := parseSMTPRestriction(rules); got != nil {
			t.Errorf("%s: reported %+v without a complete uniform restriction", name, got)
		}
	}
}

func TestSMTPRestrictionAlongsideOtherOutputRules(t *testing.T) {
	rules := strings.NewReplacer(
		`oifname "lo" accept`, `oifname "lo" tcp dport 8080 meta skuid 0 accept
		oifname "lo" tcp dport 8080 reject with tcp reset
		oifname "lo" accept`,
		"meta nfproto ipv6 accept", "meta nfproto ipv4 meta l4proto vrrp ip daddr 192.0.2.1 accept",
		"tcp dport 587 drop", "tcp dport 587 drop\n\t\tmeta nfproto ipv4 tcp dport 443 accept",
	).Replace(smtpRestrictedListing)
	want := &SMTPRestriction{Ports: []int{25, 587}, UIDs: []uint32{0, 47}, IPv6: true}
	if got := parseSMTPRestriction(rules); !reflect.DeepEqual(got, want) {
		t.Fatalf("restriction = %+v, want %+v", got, want)
	}
}
