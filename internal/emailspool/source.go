package emailspool

import (
	"bufio"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// maxSourcePreamble bounds how much of an -H file ReadSource reads. The
// options preamble is a few hundred bytes; ACL values can make it larger.
const maxSourcePreamble = 64 << 10

// maxSourceKey bounds the length of a source key.
const maxSourceKey = 255

// ReadSource returns the key of the party that sent a message, read from the
// options preamble of its Exim -H file: "auth:<id>" for an authenticated
// client, else "ip:<addr>" for a remote host (an IPv6 host as its /64), else
// "uid:<n>" for the local user that submitted it. It reads at most
// maxSourcePreamble bytes and errors when no key can be found, including a
// network message whose host address cannot be read.
func ReadSource(r io.Reader) (string, error) {
	br := bufio.NewReader(io.LimitReader(r, maxSourcePreamble))
	var uid, auth, host string
	sawHost := false
	for lineNo := 1; ; lineNo++ {
		line, err := br.ReadString('\n')
		// A partial identity at EOF or the read limit is not a source key.
		// Otherwise padding could split one sender across several gates.
		if err != nil {
			break
		}
		line = strings.TrimSuffix(line, "\n")
		if lineNo <= 4 {
			if lineNo == 2 {
				uid = sourceUID(line)
			}
			continue
		}
		name, value, ok := sourceOption(line)
		if !ok {
			break
		}
		if name == "acl" || name == "aclc" || name == "aclm" {
			// The value follows on the next lines and may hold newlines, so
			// skip it by its length, plus the newline after it.
			n, perr := strconv.Atoi(lastSourceField(value))
			if perr != nil || n < 0 || n >= maxSourcePreamble {
				break
			}
			if _, cerr := io.CopyN(io.Discard, br, int64(n)+1); cerr != nil {
				break
			}
			continue
		}
		switch name {
		case "auth_id":
			if auth == "" {
				auth = sourceAuth(value)
			}
		case "host_address":
			sawHost = true
			if host == "" {
				host = sourceHost(value)
			}
		}
	}
	switch {
	case auth != "":
		return auth, nil
	case host != "":
		return host, nil
	case sawHost:
		// Line 2 of a message received over the network names Exim's own
		// user, which all such mail shares; it is not this message's source.
		return "", errors.New("emailspool: unreadable host address in header")
	case uid != "":
		return uid, nil
	}
	return "", errors.New("emailspool: no message source in header")
}

// sourceOption splits an options line into its name and value. Exim marks a
// tainted value with a second dash and may name its quoter in parentheses.
func sourceOption(line string) (name, value string, ok bool) {
	rest, ok := strings.CutPrefix(line, "-")
	if !ok {
		return "", "", false
	}
	rest = strings.TrimPrefix(rest, "-")
	if strings.HasPrefix(rest, "(") {
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return "", "", false
		}
		rest = rest[end+1:]
	}
	name, value, _ = strings.Cut(rest, " ")
	return name, value, name != ""
}

// ACLValueLength reads "-aclm <name> <length>", the option line of an ACL
// variable. A length too large to represent extends past any spool file
// we can read, so keep skipping the value through EOF.
func ACLValueLength(line string) (int, bool) {
	name, value, _ := sourceOption(line)
	if name != "acl" && name != "aclc" && name != "aclm" {
		return 0, false
	}
	n, err := strconv.Atoi(lastSourceField(value))
	return n, n >= 0 && (err == nil || errors.Is(err, strconv.ErrRange))
}

func lastSourceField(s string) string {
	s = strings.TrimRight(s, " ")
	if i := strings.LastIndexByte(s, ' '); i >= 0 {
		return s[i+1:]
	}
	return s
}

// sourceUID reads the uid from line 2, "<login> <uid> <gid>".
func sourceUID(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return ""
	}
	n, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return ""
	}
	return "uid:" + strconv.FormatUint(n, 10)
}

// sourceAuth accepts only printable ASCII ids that fit the key.
func sourceAuth(id string) string {
	if id == "" || len("auth:")+len(id) > maxSourceKey {
		return ""
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] > 0x7e {
			return ""
		}
	}
	return "auth:" + strings.ToLower(id)
}

// sourceHost keys the host in an option value. One IPv6 customer gets a /64, so
// an IPv6 host is keyed by its /64.
func sourceHost(value string) string {
	addr := hostAddress(value)
	switch {
	case !addr.IsValid():
		return ""
	case addr.Is4():
		return "ip:" + addr.String()
	}
	return "ip:" + netip.PrefixFrom(addr, 64).Masked().String()
}

// hostAddress parses "[<addr>]:<port>", as Exim 4.100 writes it, or
// "<addr>.<port>", as older releases did. The zero Addr means unreadable.
func hostAddress(value string) netip.Addr {
	var host, port string
	if rest, ok := strings.CutPrefix(value, "["); ok {
		var found bool
		if host, port, found = strings.Cut(rest, "]:"); !found {
			return netip.Addr{}
		}
	} else {
		i := strings.LastIndexByte(value, '.')
		if i < 0 {
			return netip.Addr{}
		}
		host, port = value[:i], value[i+1:]
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return netip.Addr{}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}
