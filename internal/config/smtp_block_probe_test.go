package config

import (
	"fmt"
	"os/user"
	"reflect"
	"strings"
	"testing"
)

func openAs(uid int, local, remote string) testSocket {
	return testSocket{local: local, remote: remote, uid: uid}
}

func withSMTPUsers(t *testing.T, allowed []uint32) {
	t.Helper()
	prevUIDs, prevName := smtpAllowedUIDs, lookupUID
	smtpAllowedUIDs = func([]string) []uint32 { return allowed }
	lookupUID = func(uid string) (*user.User, error) {
		if uid == "1999" {
			return nil, user.UnknownUserIdError(1999)
		}
		return &user.User{Username: "acct" + uid}, nil
	}
	t.Cleanup(func() { smtpAllowedUIDs, lookupUID = prevUIDs, prevName })
}

func TestSMTPBlockNamesTheAccountsItWouldRefuse(t *testing.T) {
	withSMTPUsers(t, []uint32{0, 47})
	useTCPTable(t,
		listening("0.0.0.0:587"),
		openAs(1001, "192.0.2.10:40001", "203.0.113.25:587"),
		openAs(1001, "192.0.2.10:40002", "203.0.113.26:25"),
		openAs(1002, "[2001:db8::10]:40003", "[2001:db8:2::20]:25"),
		openAs(1999, "192.0.2.10:40004", "203.0.113.25:465"),
		openAs(47, "192.0.2.10:40005", "203.0.113.25:25"),
		openAs(0, "192.0.2.10:40006", "203.0.113.25:25"),
		openAs(1003, "192.0.2.10:40007", "203.0.113.25:443"),
		openAs(1004, "127.0.0.1:40008", "127.0.0.1:25"),
		openAs(1005, "192.0.2.10:40009", "192.0.2.10:25"),
		openAs(1006, "192.0.2.10:587", "203.0.113.40:465"), // a client of this host's own port
	)
	cfg := openConnConfig(t)
	cfg.Firewall.TCPOut = nil
	cfg.Firewall.SMTPPorts = []int{25, 465, 587}
	if got := probeSMTPBlock(cfg); got != nil {
		t.Fatalf("smtp_block off: %v", got)
	}

	cfg.Firewall.SMTPBlock = true
	got := probeSMTPBlock(cfg)
	if len(got) != 1 || got[0].Level != "warn" || got[0].Field != "firewall.smtp_block" ||
		!strings.Contains(got[0].Message, "acct1001, uid 1999") {
		t.Fatalf("got %v, want one warning naming acct1001 and uid 1999", got)
	}
	if strings.Contains(got[0].Message, "acct1002") {
		t.Errorf("IPv6 is not managed, so its mail is not refused: %s", got[0].Message)
	}
	cfg.Firewall.IPv6 = true
	if got, want := SMTPBlockedUsers(EffectiveFirewallConfig(cfg)), []string{"acct1001", "acct1002", "uid 1999"}; !reflect.DeepEqual(got, want) {
		t.Errorf("blocked users = %v, want %v", got, want)
	}
	found := false
	for _, r := range ValidateDeepSection(cfg, "firewall") {
		found = found || r.Field == "firewall.smtp_block"
	}
	if !found {
		t.Error("the firewall checks of doctor and the Settings save leave the accounts out")
	}

	cfg.Firewall.Enabled = false
	if got := probeSMTPBlock(cfg); got != nil {
		t.Errorf("a disabled firewall refuses nothing: %v", got)
	}
}

func TestSMTPBlockWarningIsBounded(t *testing.T) {
	withSMTPUsers(t, []uint32{0})
	var sockets []testSocket
	for i := range 14 {
		sockets = append(sockets, openAs(1100+i, fmt.Sprintf("192.0.2.10:%d", 41000+i), "203.0.113.25:25"))
	}
	useTCPTable(t, sockets...)
	cfg := openConnConfig(t)
	cfg.Firewall.SMTPBlock, cfg.Firewall.SMTPPorts = true, []int{25}
	got := probeSMTPBlock(cfg)
	if len(got) != 1 || !strings.Contains(got[0].Message, "acct1109 and 4 more") || strings.Contains(got[0].Message, "acct1110") {
		t.Fatalf("got %v, want ten names and a count", got)
	}
}

func TestSMTPBlockWithoutPortsWarns(t *testing.T) {
	cfg := openConnConfig(t)
	cfg.Firewall.SMTPBlock, cfg.Firewall.SMTPPorts = true, []int{}
	warned := func() bool {
		for _, r := range Validate(cfg) {
			if r.Level == "warn" && r.Field == "firewall.smtp_ports" {
				return true
			}
		}
		return false
	}
	if !warned() {
		t.Error("smtp_block with no ports restricts nothing and says nothing")
	}
	cfg.Firewall.SMTPPorts = []int{25}
	if warned() {
		t.Error("warned with a port set")
	}
}
