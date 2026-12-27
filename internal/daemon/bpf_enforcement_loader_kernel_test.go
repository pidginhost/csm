//go:build linux && bpf && kernelintegration

package daemon

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestKernelInstallSafeUIDsRemovesStaleHostedUIDs(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 1, MaxEntries: 16})
	if err != nil {
		t.Fatalf("create safe_uids map: %v", err)
	}
	defer func() { _ = m.Close() }()
	if err := installSafeUIDs(m, map[uint32]bool{0: true, 89: true, 1005: true, 1006: true}); err != nil {
		t.Fatal(err)
	}
	// 89 left /etc/passwd and 1006 was deleted or reassigned.
	if err := installSafeUIDs(m, map[uint32]bool{0: true, 1005: true}); err != nil {
		t.Fatal(err)
	}
	got := map[uint32]bool{}
	var uid uint32
	var v uint8
	it := m.Iterate()
	for it.Next(&uid, &v) {
		got[uid] = true
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	if want := map[uint32]bool{0: true, 89: true, 1005: true}; !maps.Equal(got, want) {
		t.Fatalf("safe_uids = %v, want %v", got, want)
	}
}

// kernelEnforcement reads the policy and ports the shipped program consults.
func kernelEnforcement(t *testing.T, c *connectionBPF) (PolicyMapPayload, []uint16) {
	t.Helper()
	var pol PolicyMapPayload
	if err := c.objs.Policy.Lookup(uint32(0), &pol); err != nil {
		t.Fatal(err)
	}
	var ports []uint16
	var port uint16
	var present uint8
	it := c.objs.ProtectedPorts.Iterate()
	for it.Next(&port, &present) {
		ports = append(ports, port)
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(ports)
	return pol, ports
}

func TestKernelReloadAppliesEnforcementPolicy(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	live := false
	publish := func(enabled, dryRun bool, ports ...int) *config.Config {
		cfg := &config.Config{}
		cfg.BPFEnforcement.Enabled = enabled
		cfg.BPFEnforcement.DirectSMTPEgress = true
		cfg.BPFEnforcement.DryRun = &live
		cfg.AutoResponse.DryRun = &dryRun
		cfg.Detection.DirectSMTPEgress.Enabled = true
		cfg.Detection.DirectSMTPEgress.DryRun = &live
		cfg.Detection.DirectSMTPEgress.Ports = ports
		config.SetActive(cfg)
		return cfg
	}

	backend, err := startConnectionBPF(context.Background(), make(chan alert.Finding, 1), publish(false, false, 25))
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{}
	d.adoptBPFEnforcer(backend)

	for _, tc := range []struct {
		name            string
		enabled, dryRun bool
		ports           []int
		wantPolicy      PolicyMapPayload
		wantPorts       []uint16
	}{
		{"enable", true, false, []int{25, 465}, PolicyMapPayload{Enforce: 1, ProtectedPorts: 2}, []uint16{25, 465}},
		{"change ports", true, false, []int{25, 587}, PolicyMapPayload{Enforce: 1, ProtectedPorts: 2}, []uint16{25, 587}},
		{"dry run", true, true, []int{25}, PolicyMapPayload{Enforce: 1, DryRun: 1, ProtectedPorts: 1}, []uint16{25}},
		{"disable", false, false, []int{25}, PolicyMapPayload{}, nil},
		{"enable again", true, false, []int{25}, PolicyMapPayload{Enforce: 1, ProtectedPorts: 1}, []uint16{25}},
	} {
		publish(tc.enabled, tc.dryRun, tc.ports...)
		d.reconcileHotReloadables()
		pol, ports := kernelEnforcement(t, backend)
		if pol != tc.wantPolicy || !slices.Equal(ports, tc.wantPorts) {
			t.Errorf("%s: kernel policy = %+v ports %v, want %+v ports %v", tc.name, pol, ports, tc.wantPolicy, tc.wantPorts)
		}
		if got := d.BPFEnforcementActive(); got != tc.enabled {
			t.Errorf("%s: enforcement active = %v, want %v", tc.name, got, tc.enabled)
		}
		if refreshing := backend.uidRefresher != nil; refreshing != tc.enabled {
			t.Errorf("%s: safe-UID refresher running = %v, want %v", tc.name, refreshing, tc.enabled)
		}
		var present uint8
		if err := backend.objs.SafeUids.Lookup(uint32(0), &present); tc.enabled && err != nil {
			t.Errorf("%s: root is not exempt: %v", tc.name, err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	backend.Run(ctx)
	// A reload that lands during shutdown must not touch the closed maps.
	d.reconcileHotReloadables()
	if d.BPFEnforcementActive() {
		t.Error("stopped tracker still reports enforcement active")
	}
}

// TestKernelSMTPDenyByDestination drives the shipped program with real
// connects from a hosted UID. Only the kernel can show which destinations it
// refuses, so each one is judged by the connect error and the decision.
func TestKernelSMTPDenyByDestination(t *testing.T) {
	const dialEnv = "CSM_BPF_SMTP_DESTINATIONS"
	if list := os.Getenv(dialEnv); list != "" {
		ifaces, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp != 0 {
				t.Fatalf("interface %s is up, an allowed connect could leave this host", iface.Name)
			}
		}
		for _, dst := range strings.Fields(list) {
			t.Logf("%s refused=%v", dst, connectRefusedByBPF(t, netip.MustParseAddrPort(dst)))
		}
		return
	}

	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	publish := func(dryRun bool, infra ...string) *config.Config {
		live := false
		cfg := &config.Config{InfraIPs: infra}
		cfg.BPFEnforcement.Enabled = true
		cfg.BPFEnforcement.DirectSMTPEgress = true
		cfg.BPFEnforcement.DryRun = &dryRun
		cfg.AutoResponse.DryRun = &live
		cfg.Detection.DirectSMTPEgress.Enabled = true
		cfg.Detection.DirectSMTPEgress.DryRun = &live
		cfg.Detection.DirectSMTPEgress.Ports = []int{25, 465, 587}
		config.SetActive(cfg)
		return cfg
	}
	infra := []string{"192.0.2.7", "198.51.100.0/24", "2001:db8::7", "2001:db8:1::/48", "::ffff:203.0.113.16/124"}
	backend, err := startConnectionBPF(context.Background(), make(chan alert.Finding, 1), publish(false, infra...))
	if err != nil {
		t.Fatal(err)
	}
	if !backend.enforcementActive() {
		t.Fatal("the kernel did not take the enforcement policy")
	}
	d := &Daemon{}
	d.adoptBPFEnforcer(backend)
	stopReader := backend.reader.Start(context.Background())
	t.Cleanup(func() {
		backend.closeEnforcement()
		_ = backend.link4.Close()
		_ = backend.link6.Close()
		stopReader()
		_ = backend.objs.Close()
	})

	local := []string{
		"127.0.0.1:25", "127.8.9.10:465", "[::1]:587", "[::ffff:127.0.0.1]:25", "[::ffff:127.8.9.10]:587",
		"0.0.0.0:25", "[::]:465", "[::ffff:0.0.0.0]:587",
	}
	relays := []string{
		"192.0.2.7:25", "[::ffff:192.0.2.7]:465", "198.51.100.200:587", "[::ffff:198.51.100.200]:25",
		"203.0.113.17:25", "[::ffff:203.0.113.17]:25", "[2001:db8::7]:465", "[2001:db8:1:2::3]:587",
	}
	remote := []string{
		"192.0.2.8:25", "[::ffff:192.0.2.8]:25", "198.51.101.1:465", "[::ffff:198.51.101.1]:587",
		"203.0.113.32:25", "[2001:db8::8]:25", "[2001:db8:2::1]:465",
		// None of these reaches this host, whatever they contain.
		"126.255.255.255:25", "128.0.0.1:25", "0.0.0.1:25", "[::2]:25", "[::127.0.0.1]:25", "[::192.0.2.7]:25",
		"[64:ff9b::7f00:1]:25", "[::ffff:0:7f00:1]:25", "[2001:db8::7f00:1]:25", "[1::]:25", "[c000:207::]:25",
	}
	expect := func(name string, want uint32, dsts ...string) {
		t.Helper()
		refused, decisions := dialAsHostedUID(t, backend, dialEnv, dsts)
		for i, dst := range dsts {
			if refused[i] != (want == 2) {
				t.Errorf("%s: connect to %s refused = %v, want %v", name, dst, refused[i], want == 2)
			}
			if decisions[i] != want {
				t.Errorf("%s: decision for %s = %d, want %d", name, dst, decisions[i], want)
			}
		}
	}
	expect("live", 0, local...)
	expect("live", 0, relays...)
	expect("live", 2, remote...)

	publish(true, infra...)
	d.reconcileHotReloadables()
	expect("dry run", 0, append(slices.Clone(local), relays...)...)
	expect("dry run", 1, remote...)

	// A dropped entry stops counting, a changed one and a new one start to.
	publish(false, "198.51.100.0/25", "192.0.2.8", "2001:db8::8")
	d.reconcileHotReloadables()
	expect("new list", 0, local...)
	expect("new list", 0, "198.51.100.1:25", "192.0.2.8:25", "[::ffff:192.0.2.8]:25", "[2001:db8::8]:25")
	expect("new list", 2, "192.0.2.7:25", "[::ffff:192.0.2.7]:25", "198.51.100.200:25", "[2001:db8::7]:25", "[2001:db8:1:2::3]:25", "203.0.113.17:25")

	// The widest IPv6 range says nothing about IPv4 destinations.
	publish(false, "::/0")
	d.reconcileHotReloadables()
	expect("all IPv6", 0, "[2001:db8::7]:25")
	expect("all IPv6", 2, "192.0.2.7:25", "[::ffff:192.0.2.7]:25")

	publish(false)
	d.reconcileHotReloadables()
	expect("empty list", 0, local...)
	expect("empty list", 2, append(slices.Clone(relays), remote...)...)
}

// dialAsHostedUID connects to each destination as UID 1001 and returns
// whether the kernel refused it and what decision it recorded.
func dialAsHostedUID(t *testing.T, backend *connectionBPF, env string, dsts []string) ([]bool, []uint32) {
	t.Helper()
	executable, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = executable.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// The inherited descriptor spares the child the root-owned build directories.
	child := exec.CommandContext(ctx, "/proc/self/fd/3", "-test.run=^TestKernelSMTPDenyByDestination$", "-test.count=1", "-test.v")
	child.ExtraFiles = []*os.File{executable}
	child.Env = []string{env + "=" + strings.Join(dsts, " ")}
	child.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 1001, Gid: 1001},
		// The program judges a connect before routing. With no interface up,
		// the connects it allows send nothing.
		Cloneflags: syscall.CLONE_NEWNET,
	}
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("connect as a hosted account: %v\n%s", err, output)
	}
	var refused []bool
	var decisions []uint32
	for _, dst := range dsts {
		no := strings.Contains(string(output), " "+dst+" refused=false")
		if yes := strings.Contains(string(output), " "+dst+" refused=true"); yes == no {
			t.Fatalf("no result for %s:\n%s", dst, output)
		}
		refused = append(refused, !no)
	}
	for len(decisions) < len(dsts) {
		select {
		case work, ok := <-backend.reader.Events():
			if !ok {
				t.Fatal("event reader stopped")
			}
			work.Process(func(ev ConnectionEvent) {
				if ev.UID != 1001 {
					return
				}
				want := netip.MustParseAddrPort(dsts[len(decisions)])
				if got, _ := netip.AddrFromSlice(ev.DstIP); got != want.Addr() || ev.DstPort != want.Port() {
					t.Fatalf("event for %v:%d, want %v", ev.DstIP, ev.DstPort, want)
				}
				decisions = append(decisions, ev.Decision)
			})
		case <-ctx.Done():
			t.Fatalf("kernel recorded %d of %d connects", len(decisions), len(dsts))
		}
	}
	return refused, decisions
}

// connectRefusedByBPF reports a connect the cgroup program refused. Any other
// outcome, such as no route or no listener, means the program let it pass.
func connectRefusedByBPF(t *testing.T, dst netip.AddrPort) bool {
	t.Helper()
	family := unix.AF_INET6
	var sa unix.Sockaddr = &unix.SockaddrInet6{Port: int(dst.Port()), Addr: dst.Addr().As16()}
	if dst.Addr().Is4() {
		family, sa = unix.AF_INET, &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	return errors.Is(unix.Connect(fd, sa), unix.EPERM)
}
