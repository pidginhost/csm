package admissionowner

import (
	"slices"
	"sync"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
)

// Status names the entries whose automatic IP blocks the configuration
// lets admission run, read at each refresh, since some of their switches
// change without a new policy. An owner without the firewall engine runs
// none and names none.
func TestOwnerStatusNamesItsBlockEntries(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	var mu sync.Mutex
	entries := []admission.Entry{admission.EntryScan, admission.EntryIncident}
	p := dryPolicy(1)
	p.BlockPaths = func() ([]admission.Entry, []string, []admission.Entry) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(entries), nil, nil
	}
	o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
	if got := o.status().Owner.BlockEntries; !slices.Equal(got, []string{"scan", "incident"}) {
		t.Fatalf("block entries = %q, want scan and incident", got)
	}
	mu.Lock()
	entries = []admission.Entry{admission.EntryScan}
	mu.Unlock()
	if got := o.status().Owner.BlockEntries; !slices.Equal(got, []string{"scan"}) {
		t.Fatalf("block entries after a config change = %q, want scan", got)
	}
	preview := previewOptions(f)
	preview.Policy = func() ExecutionPolicy { return p }
	o.Stop()
	if got := f.start(preview).status().Owner.BlockEntries; got != nil {
		t.Fatalf("an owner without the engine names %q", got)
	}
}

// Status names the preview flips the configuration leaves to legacy, read
// at each refresh like the block entries, only while admission executes.
// A dry run previews nothing live, nor does an owner without the firewall
// engine, so neither names any.
func TestOwnerStatusNamesItsPreviewFlips(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	var mu sync.Mutex
	flips := []string{admission.FlipIncident7d, admission.FlipLong}
	p := validPolicy(1)
	p.BlockPaths = func() ([]admission.Entry, []string, []admission.Entry) {
		mu.Lock()
		defer mu.Unlock()
		return nil, slices.Clone(flips), nil
	}
	o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
	if got := o.status().Owner.PreviewFlips; !slices.Equal(got, []string{"incident_7d", "long"}) {
		t.Fatalf("preview flips = %q, want incident_7d and long", got)
	}
	mu.Lock()
	flips = []string{admission.FlipMailLoginSpray}
	mu.Unlock()
	if got := o.status().Owner.PreviewFlips; !slices.Equal(got, []string{"mail_login_spray"}) {
		t.Fatalf("preview flips after a config change = %q, want mail_login_spray", got)
	}
	o.Stop()
	dry := dryPolicy(1)
	dry.BlockPaths = p.BlockPaths
	o, _, _ = policyOwner(t, f, newFakeBlocks(), dry)
	if got := o.status().Owner.PreviewFlips; got != nil {
		t.Fatalf("a dry run names preview flips %q", got)
	}
	preview := previewOptions(f)
	preview.Policy = func() ExecutionPolicy { return p }
	o.Stop()
	if got := f.start(preview).status().Owner.PreviewFlips; got != nil {
		t.Fatalf("an owner without the engine names %q", got)
	}
}

func TestPublishedOwnerStatusOwnsPreviewFlips(t *testing.T) {
	f := newOwnerFixture(t)
	flips := []string{admission.FlipLong}
	p := validPolicy(1)
	p.BlockPaths = func() ([]admission.Entry, []string, []admission.Entry) { return nil, flips, nil }
	o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
	if err := o.do(func() error {
		o.refreshStatus()
		flips[0] = admission.FlipCentralDay
		if got := o.Status().Owner.PreviewFlips; !slices.Equal(got, []string{admission.FlipLong}) {
			t.Errorf("provider mutation changed published flips to %v", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Status names the range entries the configuration leaves to legacy, read
// at each refresh, only while admission executes: a dry run and an owner
// without the firewall engine preview every block, so neither names any.
func TestOwnerStatusNamesItsPreviewEntries(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	var mu sync.Mutex
	previewed := []admission.Entry{admission.EntryNetblock, admission.EntryMailSubnet}
	p := validPolicy(1)
	p.BlockPaths = func() ([]admission.Entry, []string, []admission.Entry) {
		mu.Lock()
		defer mu.Unlock()
		return nil, nil, slices.Clone(previewed)
	}
	o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
	if got := o.status().Owner.PreviewEntries; !slices.Equal(got, []string{"netblock", "mail_subnet"}) {
		t.Fatalf("preview entries = %q, want netblock and mail_subnet", got)
	}
	mu.Lock()
	previewed = []admission.Entry{admission.EntryASNCrawl}
	mu.Unlock()
	if got := o.status().Owner.PreviewEntries; !slices.Equal(got, []string{"asn_crawl"}) {
		t.Fatalf("preview entries after a config change = %q, want asn_crawl", got)
	}
	o.Stop()
	dry := dryPolicy(1)
	dry.BlockPaths = p.BlockPaths
	o, _, _ = policyOwner(t, f, newFakeBlocks(), dry)
	if got := o.status().Owner.PreviewEntries; got != nil {
		t.Fatalf("a dry run names preview entries %q", got)
	}
	preview := previewOptions(f)
	preview.Policy = func() ExecutionPolicy { return p }
	o.Stop()
	if got := f.start(preview).status().Owner.PreviewEntries; got != nil {
		t.Fatalf("an owner without the engine names %q", got)
	}
}
