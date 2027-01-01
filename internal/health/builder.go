package health

import (
	"maps"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/queuehealth"
)

// Provider is the contract the daemon (or a stub for tests) implements
// so the snapshot builder doesn't depend on internal/daemon directly.
type Provider interface {
	Hostname() string
	StartedAt() time.Time
	LatestScan() time.Time
	BaselineAt() time.Time
	WatcherStatuses() map[string]bool
	StoreHealthy() bool
	StoreSizeMB() float64
	SeverityCounts() map[string]int
	BlocklistSize() int
	IncidentsOpen() int
	BPFEnforcementActive() bool
	HistoryCount() int
	ConfigHash() string
	BinaryHash() string
	DryRunBlocksCount() int
	AutomationStatus() AutomationStatus
	UpdateInfo() UpdateInfo
	Mode() string
	// CorrelationAttribution is nil until the first active-set merge.
	CorrelationAttribution() *CorrelationAttribution
	QueueStatuses() map[string]queuehealth.Status
}

// Build assembles a Snapshot from the provider plus the static version
// string and capability list. Safe to call from any goroutine; the
// provider's accessors are expected to be lock-protected internally.
func Build(p Provider, version string, capabilities []string) Snapshot {
	started := p.StartedAt()
	uptime := int64(0)
	if !started.IsZero() {
		uptime = int64(time.Since(started).Seconds())
	}
	caps := append([]string(nil), capabilities...)
	var wordpress map[string]WPVerificationCounts
	if wp, ok := p.(WordPressVerificationProvider); ok {
		wordpress = maps.Clone(wp.WordPressVerification())
	}
	var adm *AdmissionStatus
	if ap, ok := p.(AdmissionProvider); ok {
		adm = ap.AdmissionStatus().Clone()
	}
	var learning *LearningStatus
	if lp, ok := p.(LearningProvider); ok {
		learning = lp.LearningStatus().Clone()
	}
	var shieldOff []string
	if sp, ok := p.(ShieldCoverageProvider); ok {
		shieldOff = slices.Clone(sp.PHPShieldOff())
	}
	var incomplete map[string]int
	if ip, ok := p.(IncompleteCheckProvider); ok {
		incomplete = maps.Clone(ip.IncompleteChecks())
	}
	var unread map[string][]string
	if up, ok := p.(UnreadSiteProvider); ok {
		unread = maps.Clone(up.UnreadSites())
	}
	return Snapshot{
		IncompleteChecks:       incomplete,
		UnreadSites:            unread,
		PHPShieldOff:           shieldOff,
		WordPressVerification:  wordpress,
		Queues:                 maps.Clone(p.QueueStatuses()),
		Version:                version,
		Hostname:               p.Hostname(),
		StartedAt:              started,
		UptimeSec:              uptime,
		LatestScan:             p.LatestScan(),
		BaselineAt:             p.BaselineAt(),
		BlocklistSize:          p.BlocklistSize(),
		IncidentsOpen:          p.IncidentsOpen(),
		BPFEnforcementActive:   p.BPFEnforcementActive(),
		HistoryCount:           p.HistoryCount(),
		Severities:             cloneIntMap(p.SeverityCounts()),
		Watchers:               cloneBoolMap(p.WatcherStatuses()),
		StoreHealthy:           p.StoreHealthy(),
		StoreSizeMB:            p.StoreSizeMB(),
		ConfigHash:             p.ConfigHash(),
		BinaryHash:             p.BinaryHash(),
		Capabilities:           caps,
		Backends:               bpf.ActiveKinds(),
		BackendsUncovered:      bpf.Uncovered(),
		KernelMitigations:      kmitigation.Statuses(),
		DryRunBlocks:           p.DryRunBlocksCount(),
		Automation:             p.AutomationStatus(),
		Update:                 p.UpdateInfo(),
		Mode:                   p.Mode(),
		CorrelationAttribution: cloneCorrelationAttribution(p.CorrelationAttribution()),
		Admission:              adm,
		AntispamLearning:       learning,
	}
}

func cloneCorrelationAttribution(in *CorrelationAttribution) *CorrelationAttribution {
	if in == nil {
		return nil
	}
	return &CorrelationAttribution{
		Current:          cloneIntMap(in.Current),
		Cumulative:       cloneIntMap(in.Cumulative),
		ActiveSetUpdates: in.ActiveSetUpdates,
		Since:            in.Since,
	}
}

func cloneIntMap(m map[string]int) map[string]int {
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneBoolMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
