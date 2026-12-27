package firewall

import (
	"fmt"
	"os/user"
	"reflect"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

// fixtureLookupUser builds a Lookup-shaped stub for SMTPAllowedUIDs
// tests so they do not depend on /etc/passwd entries that may not exist on
// every test host.
func fixtureLookupUser(t *testing.T, table map[string]string) func(string) (*user.User, error) {
	t.Helper()
	return func(name string) (*user.User, error) {
		uid, ok := table[name]
		if !ok {
			return nil, fmt.Errorf("user: unknown user %q", name)
		}
		return &user.User{Uid: uid, Username: name}, nil
	}
}

func TestSMTPAllowedUIDsAlwaysIncludesRoot(t *testing.T) {
	prev := smtpAllowlistLookupUser
	smtpAllowlistLookupUser = fixtureLookupUser(t, map[string]string{})
	t.Cleanup(func() { smtpAllowlistLookupUser = prev })

	got := SMTPAllowedUIDs(nil)
	if len(got) == 0 || got[0] != 0 {
		t.Fatalf("SMTPAllowedUIDs([]) = %v, want first entry 0 (root)", got)
	}
}

// TestSMTPAllowedUIDsAlwaysIncludesMailnull is the regression guard
// for the scenario where smtp_allow_users lists cpanel + a handful of
// cpanel accounts + root but NOT mailnull. Exim's queue runner switches to
// mailnull for delivery, so its SYN packets to port 25 are dropped by the
// engine's allow-list. The queue grinds to a halt while CSM keeps
// reporting healthy.
func TestSMTPAllowedUIDsAlwaysIncludesMailnull(t *testing.T) {
	prev := smtpAllowlistLookupUser
	smtpAllowlistLookupUser = fixtureLookupUser(t, map[string]string{
		"mailnull": "47",
		"cpanel":   "201",
	})
	t.Cleanup(func() { smtpAllowlistLookupUser = prev })

	got := SMTPAllowedUIDs([]string{"cpanel"})
	has := func(uid uint32) bool {
		for _, x := range got {
			if x == uid {
				return true
			}
		}
		return false
	}
	if !has(47) {
		t.Errorf("SMTPAllowedUIDs = %v, missing mailnull (UID 47) -- queued mail will be silently dropped by the OUTPUT chain", got)
	}
	if !has(0) {
		t.Errorf("SMTPAllowedUIDs = %v, missing root (UID 0)", got)
	}
	if !has(201) {
		t.Errorf("SMTPAllowedUIDs = %v, missing operator-supplied cpanel (UID 201)", got)
	}
}

func TestSMTPAllowedUIDsDedupsRootMailnullAndConfig(t *testing.T) {
	prev := smtpAllowlistLookupUser
	smtpAllowlistLookupUser = fixtureLookupUser(t, map[string]string{
		"mailnull": "47",
		"root":     "0",
		"alice":    "1001",
	})
	t.Cleanup(func() { smtpAllowlistLookupUser = prev })

	got := SMTPAllowedUIDs([]string{"root", "mailnull", "alice", "alice"})
	want := []uint32{0, 47, 1001}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SMTPAllowedUIDs = %v, want %v (root + mailnull + alice, no duplicates)", got, want)
	}
}

func TestSMTPAllowedUIDsSkipsUnknownUsers(t *testing.T) {
	prev := smtpAllowlistLookupUser
	smtpAllowlistLookupUser = fixtureLookupUser(t, map[string]string{
		"mailnull": "47",
		"valid":    "1001",
	})
	t.Cleanup(func() { smtpAllowlistLookupUser = prev })

	got := SMTPAllowedUIDs([]string{"valid", "ghost", "alsoghost"})
	want := []uint32{0, 47, 1001}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SMTPAllowedUIDs = %v, want %v (unknown users skipped, not fatal)", got, want)
	}
}

func TestSMTPAllowedUIDsMailnullAbsentDoesNotCrash(t *testing.T) {
	prev := smtpAllowlistLookupUser
	smtpAllowlistLookupUser = fixtureLookupUser(t, map[string]string{
		"cpanel": "201",
	})
	t.Cleanup(func() { smtpAllowlistLookupUser = prev })

	got := SMTPAllowedUIDs([]string{"cpanel"})
	want := []uint32{0, 201}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SMTPAllowedUIDs = %v, want %v (mailnull absent on host -> only root + cpanel)", got, want)
	}
}

// The built-in allow list names cPanel users. On a host without them the
// firewall still resolves root and mailnull and does not fail.
func TestDefaultSMTPAllowUsersWithoutCPanelUsers(t *testing.T) {
	def := DefaultConfig().SMTPAllowUsers
	if want := []string{"cpanel", "mailman"}; !reflect.DeepEqual(def, want) {
		t.Fatalf("DefaultConfig().SMTPAllowUsers = %#v, want %#v", def, want)
	}
	prev := smtpAllowlistLookupUser
	smtpAllowlistLookupUser = fixtureLookupUser(t, map[string]string{"mailnull": "47"})
	t.Cleanup(func() { smtpAllowlistLookupUser = prev })

	if got, want := SMTPAllowedUIDs(def), []uint32{0, 47}; !reflect.DeepEqual(got, want) {
		t.Errorf("SMTPAllowedUIDs(default) = %v, want %v", got, want)
	}
}

// A mail server that runs as its own system user keeps sending without an
// operator listing it. A hosted account that took such a name does not.
func TestSMTPAllowedUIDsIncludeTheHostMailServer(t *testing.T) {
	platform.ResetForTest()
	none := platform.PanelNone
	platform.SetOverrides(platform.Overrides{Panel: &none})
	t.Cleanup(platform.ResetForTest)
	withUsers := func(table map[string]string) {
		prev := smtpAllowlistLookupUser
		smtpAllowlistLookupUser = fixtureLookupUser(t, table)
		t.Cleanup(func() { smtpAllowlistLookupUser = prev })
	}
	withUsers(map[string]string{"postfix": "89", "Debian-exim": "101", "stalwart": "998"})
	got := SMTPAllowedUIDs([]string{})
	slices.Sort(got)
	if want := []uint32{0, 89, 101, 998}; !reflect.DeepEqual(got, want) {
		t.Errorf("system mail users: SMTPAllowedUIDs = %v, want %v", got, want)
	}
	withUsers(map[string]string{"postfix": "1500", "Debian-exim": "1501", "dovenull": "1000"})
	if got := SMTPAllowedUIDs([]string{}); !reflect.DeepEqual(got, []uint32{0}) {
		t.Errorf("hosted accounts with mail user names: SMTPAllowedUIDs = %v, want only root", got)
	}
}
