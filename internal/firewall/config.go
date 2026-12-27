package firewall

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
)

// FirewallConfig defines the nftables firewall configuration.
type FirewallConfig struct {
	Enabled bool `yaml:"enabled"`

	// Open ports (IPv4)
	TCPIn  []int `yaml:"tcp_in"`
	TCPOut []int `yaml:"tcp_out"`
	UDPIn  []int `yaml:"udp_in"`
	UDPOut []int `yaml:"udp_out"`

	// IPv6 - enable dual-stack filtering
	IPv6    bool  `yaml:"ipv6"`
	TCP6In  []int `yaml:"tcp6_in"`  // if empty, uses tcp_in
	TCP6Out []int `yaml:"tcp6_out"` // if empty, uses tcp_out
	UDP6In  []int `yaml:"udp6_in"`  // if empty, uses udp_in
	UDP6Out []int `yaml:"udp6_out"` // if empty, uses udp_out

	// Ports restricted to infra IPs only
	RestrictedTCP []int `yaml:"restricted_tcp"`

	// RequiredTCPOut declares outbound TCP ports a service on this host needs.
	// It is checked, never merged: validation warns when an effective outbound
	// family policy omits one, so an integration can state its
	// requirement in its own conf.d fragment and have `csm doctor` verify it
	// against the effective policy.
	RequiredTCPOut []int `yaml:"required_tcp_out"`

	// TCPOutAllow permits outbound TCP to a specific destination on a port
	// range. tcp_out is []int and cannot express a range, so a host acting as
	// a client for a range-using protocol (passive FTP data channels) has no
	// way to state its need without opening every high port to the internet.
	// Empty means no destination-scoped egress, which is the prior behaviour.
	TCPOutAllow []OutAllowRule `yaml:"tcp_out_allow"`

	// ProtocolAllow accepts an IP protocol that has no ports, such as VRRP
	// between the members of a high-availability pair, to and from listed
	// peers only. tcp/udp/icmp have their own keys and are not accepted here.
	ProtocolAllow []ProtocolAllowRule `yaml:"protocol_allow"`

	// TCPInAllow opens one TCP port to listed sources only. The accepts
	// precede the blocklists, so a listed source keeps reaching that port
	// when it is blocked, and stays blockable on every other port.
	TCPInAllow []InAllowRule `yaml:"tcp_in_allow"`

	// Passive FTP range
	PassiveFTPStart int `yaml:"passive_ftp_start"`
	PassiveFTPEnd   int `yaml:"passive_ftp_end"`

	// Infra IPs (CIDR notation)
	InfraIPs []string `yaml:"infra_ips"`

	// Rate limiting (per-source nftables meters). SYN/conn-rate/UDP are
	// dual-stack (IPv6 keyed per /64); ConnLimit is IPv4-only (per-source
	// ct count uses nf_conncount, whose GC has a kernel UAF on the el8 kernel).
	ConnRateLimit      int  `yaml:"conn_rate_limit"` // new connections per minute per source (IPv6 per /64)
	SYNFloodProtection bool `yaml:"syn_flood_protection"`
	ConnLimit          int  `yaml:"conn_limit"` // max concurrent connections per IPv4 source, IPv4 only (0 = disabled)

	// DropIPv4Options drops inbound IPv4 TCP packets that carry IP options
	// before conntrack, NAT and every accept. Ordinary TCP never sets them,
	// and options on a connection request are what CVE-2026-98432 needs on
	// an unpatched kernel. Off only for workloads that rely on IP options,
	// such as CIPSO labels.
	DropIPv4Options bool `yaml:"drop_ipv4_options"`

	// BlockForwarded drops blocked addresses before conntrack and NAT, so a
	// block also covers traffic this host forwards (ports published by
	// containers, port forwards, routed and VPN traffic). Off only where the
	// host must carry other parties' traffic untouched.
	BlockForwarded bool `yaml:"block_forwarded"`

	// Per-port flood protection - per-source rate limit per port and IP family
	// (IPv6 per /64).
	PortFlood []PortFloodRule `yaml:"port_flood"`

	// UDP flood protection - per-source rate limit on UDP packets (IPv6 per /64)
	UDPFlood      bool `yaml:"udp_flood"`
	UDPFloodRate  int  `yaml:"udp_flood_rate"`  // packets per second
	UDPFloodBurst int  `yaml:"udp_flood_burst"` // burst allowance

	// Country blocking
	CountryBlock  []string `yaml:"country_block"` // ISO country codes
	CountryDBPath string   `yaml:"country_db_path"`

	// Ports to drop silently without logging (reduces log noise from scanners)
	DropNoLog []int `yaml:"drop_nolog"`

	// Max blocked IPs (prevents memory exhaustion, 0 = unlimited)
	DenyIPLimit     int `yaml:"deny_ip_limit"`
	DenyTempIPLimit int `yaml:"deny_temp_ip_limit"`
	// DenyTempIPLimitNegative records a negative deny_temp_ip_limit the
	// loader read as 0, so validation can warn about what was written.
	DenyTempIPLimitNegative bool `yaml:"-" json:"-"`

	// Outbound SMTP restriction - block outgoing mail except from allowed users
	SMTPBlock      bool     `yaml:"smtp_block"`
	SMTPAllowUsers []string `yaml:"smtp_allow_users"` // usernames allowed to send
	SMTPPorts      []int    `yaml:"smtp_ports"`

	// LocalPortLocks lets only the listed users (and root) open new
	// connections to a port on this host, as "PORT:user,user".
	LocalPortLocks []string `yaml:"local_port_locks"`

	// Dynamic DNS - resolve hostnames to IPs, update allowed set periodically
	DynDNSHosts []string `yaml:"dyndns_hosts"`

	// Logging
	LogDropped bool `yaml:"log_dropped"`
	LogRate    int  `yaml:"log_rate"` // log entries per minute

	// DoS-exempt ranges - source CIDRs excluded from connection/mail-port
	// meters and auto-subnet escalation. Intended for shared-source ranges
	// such as carrier CGNAT blocks and well-known mail-provider egress.
	DOSExemptRanges             []string `yaml:"dos_exempt_ranges"`
	DOSExemptKnownMailProviders *bool    `yaml:"dos_exempt_known_mail_providers"`
}

// MergeInfraIPs returns the effective firewall infra list in configuration
// order. Equivalent IP spellings share one entry because nftables enforces the
// parsed address or network, not the operator's original text.
func MergeInfraIPs(topLevel, firewallSpecific []string) []string {
	const infraIPHintCap = 1 << 16
	hint := len(topLevel) + len(firewallSpecific)
	if hint < 0 || hint > infraIPHintCap {
		hint = infraIPHintCap
	}

	seen := make(map[string]struct{}, hint)
	merged := make([]string, 0, hint)
	appendEntries := func(entries []string) {
		for _, raw := range entries {
			entry := strings.TrimSpace(raw)
			if entry == "" {
				continue
			}
			key := canonicalInfraIPKey(entry)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, entry)
		}
	}
	appendEntries(topLevel)
	appendEntries(firewallSpecific)
	if len(merged) == 0 {
		return nil
	}
	return merged
}

func canonicalInfraIPKey(entry string) string {
	if _, network, err := net.ParseCIDR(entry); err == nil {
		return "network:" + network.String()
	}
	if ip := net.ParseIP(entry); ip != nil {
		bits := net.IPv6len * 8
		if ip.To4() != nil {
			bits = net.IPv4len * 8
		}
		return "network:" + (&net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}).String()
	}
	return "host:" + strings.ToLower(strings.TrimSuffix(entry, "."))
}

func effectiveIPv6Ports(ipv4, ipv6 []int) []int {
	if len(ipv6) > 0 {
		return ipv6
	}
	return ipv4
}

// restrictedOutputNeedsIPv4Bypass reports whether the restricted output chain
// would drop all IPv4 egress. effectiveIPv6Ports mirrors IPv4 out-ports onto
// IPv6 but never the reverse, so configuring only IPv6 egress ports puts the
// shared inet chain into DROP mode with no IPv4 accept rules. Callers invoke
// this only on the restricted path and, when true, must accept IPv4 wholesale
// after the SMTP guard so smtp_block still applies to IPv4.
func (c *FirewallConfig) restrictedOutputNeedsIPv4Bypass() bool {
	return len(c.TCPOut) == 0 && len(c.UDPOut) == 0
}

// SMTPRestricted reports whether the output chain limits mail ports to the
// allowed users. It does not depend on an outbound port list.
func (c *FirewallConfig) SMTPRestricted() bool {
	return c.SMTPBlock && len(c.SMTPPorts) > 0
}

// ExemptKnownMailProviders reports whether bundled mail-provider ranges are
// included in the DoS-exempt set. Defaults to true when unset.
func (c *FirewallConfig) ExemptKnownMailProviders() bool {
	if c.DOSExemptKnownMailProviders == nil {
		return true
	}
	return *c.DOSExemptKnownMailProviders
}

// ParseOutAllowDst accepts a bare IP or a CIDR and returns it as a network.
// A bare address becomes a host route; mapped IPv4 prefixes use IPv4 widths.
func ParseOutAllowDst(dst string) (*net.IPNet, error) {
	if dst == "" {
		return nil, errors.New("dst is required")
	}
	if _, network, err := net.ParseCIDR(dst); err == nil {
		if ip4 := network.IP.To4(); ip4 != nil {
			// ParseCIDR retains a 128-bit mask for mapped IPv4 prefixes.
			// The engine loads only four bytes, so normalize both together.
			network.IP = ip4
			network.Mask = network.Mask[len(network.Mask)-net.IPv4len:]
		}
		return network, nil
	}
	ip := net.ParseIP(dst)
	if ip == nil {
		return nil, fmt.Errorf("dst %q is neither an IP address nor a CIDR", dst)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}, nil
	}
	return &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}, nil
}

// OutAllowRule permits outbound TCP to one destination on a port range.
// Dst is an IP or CIDR; 0.0.0.0/0 and ::/0 mean any destination in that family.
type OutAllowRule struct {
	Dst       string `yaml:"dst"`
	PortStart int    `yaml:"port_start"`
	PortEnd   int    `yaml:"port_end"`
}

// ProtocolAllowRule accepts one portless IP protocol from and to its peers.
// Each peer is an IP or CIDR, parsed as a tcp_out_allow destination.
type ProtocolAllowRule struct {
	Protocol string   `yaml:"protocol"`
	Peers    []string `yaml:"peers"`
}

// InAllowRule accepts inbound TCP on one port from its sources.
// Each source is an IP or CIDR, parsed as a tcp_out_allow destination.
type InAllowRule struct {
	Port    int      `yaml:"port"`
	Sources []string `yaml:"sources"`
}

// Networks returns the sources the engine renders an accept for: none when
// the port is out of range, and otherwise every parseable source that is not
// world-wide, IPv6 ones only while dual-stack filtering is on. Validation
// reports what this leaves out; callers must not widen it.
func (r InAllowRule) Networks(ipv6Enabled bool) []*net.IPNet {
	if r.Port < 1 || r.Port > 65535 {
		return nil
	}
	var out []*net.IPNet
	for _, source := range r.Sources {
		network, err := ParseOutAllowDst(source)
		if err != nil {
			continue
		}
		if ones, _ := network.Mask.Size(); ones == 0 {
			continue
		}
		if network.IP.To4() == nil && !ipv6Enabled {
			continue
		}
		out = append(out, network)
	}
	return out
}

// allowedProtocol is an IP protocol protocol_allow can name, with the
// link-local multicast groups it advertises to.
type allowedProtocol struct {
	number byte
	groups []net.IP
}

var allowedProtocols = map[string]allowedProtocol{
	// VRRP (RFC 5798) advertises to 224.0.0.18 and, as VRRPv3, ff02::12.
	"vrrp": {number: 112, groups: []net.IP{net.IPv4(224, 0, 0, 18).To4(), net.ParseIP("ff02::12")}},
}

// ProtocolAllowNames lists the protocols firewall.protocol_allow accepts.
func ProtocolAllowNames() []string {
	names := make([]string, 0, len(allowedProtocols))
	for name := range allowedProtocols {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// PortFloodRule defines per-port connection rate limiting.
type PortFloodRule struct {
	Port    int    `yaml:"port"`
	Proto   string `yaml:"proto"`   // "tcp" or "udp"
	Hits    int    `yaml:"hits"`    // max new connections
	Seconds int    `yaml:"seconds"` // time window in seconds
}

// DefaultConfig returns a sensible default firewall configuration
// matching a typical cPanel server.
func DefaultConfig() *FirewallConfig {
	return &FirewallConfig{
		Enabled: false,
		// SSH (22) is absent from this fallback so a config that omits
		// tcp_in never gains public SSH on upgrade; the shipped csm.yaml
		// lists 22 for new installs. TCP 853 enables DNS-over-TLS; UDP 853 enables
		// DNS-over-QUIC.
		TCPIn: []int{
			20, 21, 25, 26, 53, 80, 110, 143, 443, 465, 587,
			853, 993, 995, 2077, 2078, 2079, 2080, 2082, 2083,
			2091, 2095, 2096,
		},
		TCPOut: []int{
			20, 21, 25, 26, 37, 43, 53, 80, 110, 113, 443,
			465, 587, 853, 873, 993, 995, 2082, 2083, 2086, 2087,
			2089, 2195, 2325, 2703,
		},
		UDPIn: []int{53, 443, 853},
		// 6277/24441 are DCC/Pyzor network checks used by SpamAssassin.
		// Without them outbound spam-scoring queries silently fail.
		UDPOut:          []int{53, 113, 123, 443, 853, 873, 6277, 24441},
		RestrictedTCP:   []int{2086, 2087, 2325, 9443},
		TCPOutAllow:     nil,
		PassiveFTPStart: 49152,
		PassiveFTPEnd:   65534,
		// 200 new connections per minute per source (IPv6 aggregated per /64).
		// Sized to tolerate shared CGNAT egress (residential ISPs / mobile
		// carriers) where hundreds of subscribers share a single public
		// address; the original 30/min default produced spurious drops on
		// such ranges.
		ConnRateLimit:      200,
		SYNFloodProtection: true,
		// 400 concurrent connections per IPv4 source. Sized for power users
		// (multi-tab webmail + IMAP IDLE on multiple devices + Thunderbird
		// parallel send + HTTPS browsing) plus headroom for shared CGNAT
		// egress IPs. Operators with very heavy IDLE-style workloads can
		// raise it further.
		ConnLimit:       400,
		DropIPv4Options: true,
		BlockForwarded:  true,
		// 600 hits / 300 s = 120 new connections per minute per source IP.
		// Sized to tolerate normal MUA bursts (Thunderbird/iPhone/Outlook each
		// open 5-15 parallel sessions when sending one email or syncing IMAP
		// after suspend) while still catching true single-IP floods. Detection
		// of low-and-slow scanners belongs to userspace, not this rule.
		PortFlood: []PortFloodRule{
			{Port: 25, Proto: "tcp", Hits: 600, Seconds: 300},
			{Port: 465, Proto: "tcp", Hits: 600, Seconds: 300},
			{Port: 587, Proto: "tcp", Hits: 600, Seconds: 300},
		},
		UDPFlood:        true,
		UDPFloodRate:    100,
		UDPFloodBurst:   500,
		DropNoLog:       []int{23, 67, 68, 111, 113, 135, 136, 137, 138, 139, 445, 500, 513, 520},
		DenyIPLimit:     3000,
		DenyTempIPLimit: 500,
		SMTPBlock:       false,
		// cPanel's own sender and Mailman; users missing on a host are skipped.
		SMTPAllowUsers: []string{"cpanel", "mailman"},
		SMTPPorts:      []int{25, 465, 587},
		LogDropped:     true,
		LogRate:        5,
	}
}
