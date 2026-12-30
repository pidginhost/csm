package webui

import "github.com/pidginhost/csm/internal/blockop"

// coveringSubnetWarning says why an allowed address may still be dropped.
// Empty when no blocked subnet covers it or the blocker cannot tell.
func (s *Server) coveringSubnetWarning(ip string) string {
	if cidr := blockop.CoveringSubnet(s.blocker, ip); cidr != "" {
		return blockop.SubnetWarning(cidr)
	}
	return ""
}
