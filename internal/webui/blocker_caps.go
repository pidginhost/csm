package webui

import (
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// Optional firewall capabilities the Web UI uses when the IPBlocker behind
// it has them. Test stubs may implement any subset. The firewall engine
// implements all of them, and the assertions below check that at compile
// time: renaming an engine method fails the build instead of quietly turning
// a Web UI action into a 503 or a skipped step.
type (
	forceBlocker interface {
		BlockIPForce(ip, reason, source string, timeout time.Duration) error
	}
	lifetimeKeepingBlocker interface {
		BlockIPForcePreserveLifetime(ip, reason, source string, timeout time.Duration) error
	}
	undoableBlocker interface {
		BlockIPForUndo(ip, reason string, timeout time.Duration) (before, after *firewall.BlockedEntry, err error)
	}
	undoableUnblocker interface {
		UnblockIPForUndo(ip string) (before *firewall.BlockedEntry, err error)
	}
	selfUnbanner interface {
		UnbanIP(ip string) error
	}
	blockRestorer interface {
		RestoreBlockIfUnchanged(ip string, expected, prior *firewall.BlockedEntry) error
	}
	allowRestorer interface {
		RestoreAllowIfUnchanged(ip, source string, expected []firewall.AllowedEntry, prior *firewall.AllowedEntry) error
	}
	ipAllower interface {
		AllowIP(ip, reason, source string) error
	}
	ipTempAllower interface {
		TempAllowIP(ip, reason, source string, timeout time.Duration) error
	}
	allowRemover interface {
		RemoveAllowIP(ip string) error
	}
	allowSourceRemover interface {
		RemoveAllowIPBySource(ip, source string) error
	}
	subnetBlocker interface {
		BlockSubnetRequest(req firewall.ActionRequest, budget *firewall.ScanAdmission) error
	}
	subnetUnblocker interface {
		UnblockSubnet(cidr string) error
	}
	subnetReader interface {
		BlockedSubnets() []firewall.SubnetEntry
	}
	conditionalSubnetUnblocker interface {
		UnblockSubnetIfUnchanged(expected firewall.SubnetEntry) error
	}
	blockFlusher interface {
		FlushBlocked() error
	}
	cloudflareChecker interface {
		CloudflareCovers(ip string) bool
	}
)

var (
	_ IPBlocker                  = (*firewall.Engine)(nil)
	_ forceBlocker               = (*firewall.Engine)(nil)
	_ lifetimeKeepingBlocker     = (*firewall.Engine)(nil)
	_ undoableBlocker            = (*firewall.Engine)(nil)
	_ undoableUnblocker          = (*firewall.Engine)(nil)
	_ selfUnbanner               = (*firewall.Engine)(nil)
	_ blockRestorer              = (*firewall.Engine)(nil)
	_ allowRestorer              = (*firewall.Engine)(nil)
	_ ipAllower                  = (*firewall.Engine)(nil)
	_ ipTempAllower              = (*firewall.Engine)(nil)
	_ allowRemover               = (*firewall.Engine)(nil)
	_ allowSourceRemover         = (*firewall.Engine)(nil)
	_ subnetBlocker              = (*firewall.Engine)(nil)
	_ subnetUnblocker            = (*firewall.Engine)(nil)
	_ subnetReader               = (*firewall.Engine)(nil)
	_ conditionalSubnetUnblocker = (*firewall.Engine)(nil)
	_ blockFlusher               = (*firewall.Engine)(nil)
	_ cloudflareChecker          = (*firewall.Engine)(nil)
)
