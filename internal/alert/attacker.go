package alert

// SubnetSprayCIDR returns the subnet a mail or SMTP password spray names in
// its structured CIDRs. Other findings, and a spray without exactly one
// subnet, return "": a crawl's subnets are block targets, not an attacker
// identity.
func SubnetSprayCIDR(f Finding) string {
	switch f.Check {
	case "mail_subnet_spray", "smtp_subnet_spray":
	default:
		return ""
	}
	if len(f.CIDRs) != 1 {
		return ""
	}
	return f.CIDRs[0]
}

// AttackerAddress returns what a finding names as the attack source:
// SourceIP, or the subnet of a password spray. SourceIP comes first so a
// spray parked by an older daemon, with its subnet in SourceIP, reads the
// same as a new one.
func AttackerAddress(f Finding) string {
	if f.SourceIP != "" {
		return f.SourceIP
	}
	return SubnetSprayCIDR(f)
}

// IsModSecLogFinding reports whether the finding describes an inbound WAF
// match. Its tenant is the owner of the requested name, for display only.
func IsModSecLogFinding(check string) bool {
	switch check {
	case "modsec_warning_realtime", "modsec_block_realtime", "modsec_block_escalation",
		"modsec_csm_block_escalation", "modsec_low_confidence_burst", "modsec_classifier_gap":
		return true
	default:
		return false
	}
}
