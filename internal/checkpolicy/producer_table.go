package checkpolicy

import (
	"slices"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// ProducerEntry is one producer of admission evidence: what it registers,
// and the parser its observations name.
type ProducerEntry struct {
	Spec   admission.ProducerSpec
	Parser admission.ParserRef
}

// Producer IDs the readers name when they stamp an observation.
const (
	ProducerSSHLog         admission.ProducerID = "sshd_log"
	ProducerSSHJournal     admission.ProducerID = "sshd_journal"
	ProducerSSHLoginScan   admission.ProducerID = "ssh_login_scan"
	ProducerPAMSocket      admission.ProducerID = "pam_socket"
	ProducerFTPLog         admission.ProducerID = "ftp_log"
	ProducerFTPScan        admission.ProducerID = "ftp_scan"
	ProducerFTPJournal     admission.ProducerID = "ftp_journal"
	ProducerEximLog        admission.ProducerID = "exim_log"
	ProducerEximHistory    admission.ProducerID = "exim_history"
	ProducerMailLog        admission.ProducerID = "mail_log"
	ProducerMailJournal    admission.ProducerID = "mail_journal"
	ProducerStalwartLog    admission.ProducerID = "stalwart_log"
	ProducerAccessLog      admission.ProducerID = "access_log"
	ProducerDomlogScan     admission.ProducerID = "domlog_scan"
	ProducerHAProxyJournal admission.ProducerID = "haproxy_journal"
	// ProducerHAProxyRewritten is haproxy's journal while its configuration
	// replaces the client address it logs, or could not be read.
	ProducerHAProxyRewritten admission.ProducerID = "haproxy_rewritten"
	ProducerModSecLog        admission.ProducerID = "modsec_log"
	ProducerModSecAuditScan  admission.ProducerID = "modsec_audit_scan"
	ProducerCpanelAccessLog  admission.ProducerID = "cpanel_access_log"
	ProducerCpanelScan       admission.ProducerID = "cpanel_access_scan"
	ProducerReputationScan   admission.ProducerID = "reputation_scan"
	ProducerConnectionScan   admission.ProducerID = "connection_scan"
	ProducerPHPRelaySpool    admission.ProducerID = "php_relay_spool"
)

// The attribution kinds each producer's parsers read addresses by.
var (
	mintsPeer        = admission.Attributions(admission.AttributionPeer)
	mintsHTTPPeer    = admission.Attributions(admission.AttributionHTTPPeer)
	mintsHTTPClient  = admission.Attributions(admission.AttributionHTTPPeer, admission.AttributionTrustedHTTPChain)
	mintsDerived     = admission.Attributions(admission.AttributionDerived)
	mintsDestination = admission.Attributions(admission.AttributionSocketDestination)
)

// Syslog file producers declare no attribution: their lines can alert but
// cannot mint evidence, including when a caller bypasses AdmissionEvidence.
// producerTable lists every producer of address evidence. Realtime and
// scheduled readers are separate producers because each has its own
// observation stream. Admission has no realtime entry: both reach the
// single-address scan admission. Claims are the kinds a producer's findings
// may carry: a vhost log names a domain, a login names an authenticated
// account or mailbox, a request names a host it chose itself.
var producerTable = []ProducerEntry{
	{admission.ProducerSpec{ID: ProducerSSHLog, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"ssh_login_unknown_ip"}, Claims: []admission.ClaimKind{admission.ClaimAccount}},
		admission.ParserRef{Name: "sshd", Version: 1}},
	{admission.ProducerSpec{ID: ProducerSSHLoginScan, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"ssh_login_unknown_ip"}, Claims: []admission.ClaimKind{admission.ClaimAccount}},
		admission.ParserRef{Name: "sshd", Version: 1}},
	{admission.ProducerSpec{ID: ProducerSSHJournal, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"ssh_login_unknown_ip"}, Claims: []admission.ClaimKind{admission.ClaimAccount}, Attribution: mintsPeer},
		admission.ParserRef{Name: "sshd", Version: 1}},
	{admission.ProducerSpec{ID: ProducerPAMSocket, Entry: admission.EntryScan, Observation: admission.ObservationEventSeq,
		Checks: []string{"pam_bruteforce", "credential_stuffing"}, Attribution: mintsPeer},
		admission.ParserRef{Name: "pam_csm", Version: 1}},
	{admission.ProducerSpec{ID: ProducerFTPLog, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"ftp_auth_failure_realtime"}},
		admission.ParserRef{Name: "pureftpd", Version: 1}},
	{admission.ProducerSpec{ID: ProducerFTPScan, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"ftp_bruteforce"}},
		admission.ParserRef{Name: "pureftpd", Version: 1}},
	{admission.ProducerSpec{ID: ProducerFTPJournal, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"ftp_auth_failure_realtime", "ftp_bruteforce"}, Attribution: mintsPeer},
		admission.ParserRef{Name: "pureftpd", Version: 1}},
	{admission.ProducerSpec{ID: ProducerEximLog, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"smtp_bruteforce", "smtp_subnet_spray", "smtp_probe_abuse", "email_cloud_relay_abuse", "mail_account_compromised"},
		Claims: []admission.ClaimKind{admission.ClaimAccount, admission.ClaimMailbox}, Attribution: mintsPeer},
		admission.ParserRef{Name: "exim", Version: 1}},
	{admission.ProducerSpec{ID: ProducerEximHistory, Entry: admission.EntryScan, Observation: admission.ObservationScanPass,
		Checks: []string{"email_cloud_relay_abuse"}, Claims: []admission.ClaimKind{admission.ClaimAccount, admission.ClaimMailbox}, Attribution: mintsPeer},
		admission.ParserRef{Name: "exim", Version: 1}},
	{admission.ProducerSpec{ID: ProducerMailLog, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		// Postfix hosts track SMTP auth failures from the mail log too.
		Checks: []string{"mail_bruteforce", "mail_subnet_spray", "mail_account_compromised", "smtp_bruteforce", "smtp_subnet_spray"},
		Claims: []admission.ClaimKind{admission.ClaimAccount, admission.ClaimMailbox}},
		admission.ParserRef{Name: "dovecot", Version: 1}},
	{admission.ProducerSpec{ID: ProducerMailJournal, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"mail_bruteforce", "mail_subnet_spray", "mail_account_compromised", "smtp_bruteforce", "smtp_subnet_spray"},
		Claims: []admission.ClaimKind{admission.ClaimAccount, admission.ClaimMailbox}, Attribution: mintsPeer},
		admission.ParserRef{Name: "dovecot", Version: 1}},
	{admission.ProducerSpec{ID: ProducerStalwartLog, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		// SMTP, IMAP, POP3 and ManageSieve listeners log the TCP peer.
		// HTTP listener events never carry an attribution.
		Checks: []string{"mail_bruteforce", "mail_subnet_spray", "mail_account_compromised", "smtp_bruteforce", "smtp_subnet_spray", "email_cloud_relay_abuse", "stalwart_ban"},
		Claims: []admission.ClaimKind{admission.ClaimAccount, admission.ClaimMailbox}, Attribution: mintsPeer},
		admission.ParserRef{Name: "stalwart", Version: 1}},
	{admission.ProducerSpec{ID: ProducerAccessLog, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"wp_login_bruteforce", "xmlrpc_abuse", "admin_panel_bruteforce"}, Attribution: mintsHTTPPeer},
		admission.ParserRef{Name: "access_log", Version: 1}},
	{admission.ProducerSpec{ID: ProducerHAProxyJournal, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"wp_login_bruteforce", "xmlrpc_abuse", "admin_panel_bruteforce"}, Attribution: mintsHTTPPeer},
		admission.ParserRef{Name: "haproxy", Version: 1}},
	{admission.ProducerSpec{ID: ProducerHAProxyRewritten, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"wp_login_bruteforce", "xmlrpc_abuse", "admin_panel_bruteforce"}},
		admission.ParserRef{Name: "haproxy", Version: 1}},
	{admission.ProducerSpec{ID: ProducerDomlogScan, Entry: admission.EntryScan, Observation: admission.ObservationScanPass,
		Checks: []string{"wp_login_bruteforce", "xmlrpc_abuse", "wp_user_enumeration", "wp_comment_flood", "http_request_flood", "http_ua_spoof",
			"http_scanner_profile", "http_claimed_bot_unverified", "http_asn_crawl"},
		Claims: []admission.ClaimKind{admission.ClaimDomain}, Attribution: mintsHTTPClient},
		admission.ParserRef{Name: "access_log", Version: 1}},
	{admission.ProducerSpec{ID: ProducerModSecLog, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"modsec_block_escalation", "modsec_csm_block_escalation"}, Claims: []admission.ClaimKind{admission.ClaimRequestName}, Attribution: mintsHTTPPeer},
		admission.ParserRef{Name: "modsec", Version: 1}},
	{admission.ProducerSpec{ID: ProducerModSecAuditScan, Entry: admission.EntryScan, Observation: admission.ObservationScanPass,
		Checks: []string{"waf_attack_blocked"}, Attribution: mintsHTTPPeer},
		admission.ParserRef{Name: "modsec_audit", Version: 1}},
	{admission.ProducerSpec{ID: ProducerCpanelAccessLog, Entry: admission.EntryScan, Observation: admission.ObservationLogCursor,
		Checks: []string{"api_auth_failure_realtime"}, Attribution: mintsPeer},
		admission.ParserRef{Name: "cpsrvd", Version: 1}},
	{admission.ProducerSpec{ID: ProducerCpanelScan, Entry: admission.EntryScan, Observation: admission.ObservationScanPass,
		Checks: []string{"api_auth_failure", "webmail_bruteforce"}, Attribution: mintsPeer},
		admission.ParserRef{Name: "cpsrvd", Version: 1}},
	{admission.ProducerSpec{ID: ProducerReputationScan, Entry: admission.EntryScan, Observation: admission.ObservationScanPass,
		Checks: []string{"ip_reputation"}, Attribution: mintsDerived},
		admission.ParserRef{Name: "reputation", Version: 1}},
	{admission.ProducerSpec{ID: ProducerConnectionScan, Entry: admission.EntryScan, Observation: admission.ObservationScanPass,
		Checks: []string{"c2_connection"}, Attribution: mintsDestination},
		admission.ParserRef{Name: "proc_net_tcp", Version: 1}},
	{admission.ProducerSpec{ID: ProducerPHPRelaySpool, Entry: admission.EntryScan, Observation: admission.ObservationEventSeq,
		// The client address is PHP's REMOTE_ADDR as written into a mail
		// header any local account can forge: no socket CSM observed, so no
		// attribution kind, and its findings mint nothing.
		Checks: []string{"email_php_form_relay"}},
		admission.ParserRef{Name: "exim_spool", Version: 1}},
}

// writableLogProducers read syslog files. Any local user can write a line
// there under any program name, so a line names no one who connected: their
// findings alert and never block, and their successes are not logins.
// haproxy's rewritten log belongs here too: whoever sends the header or
// PROXY line chooses the address.
var writableLogProducers = map[admission.ProducerID]bool{
	ProducerSSHLog: true, ProducerSSHLoginScan: true, ProducerMailLog: true, ProducerFTPLog: true, ProducerFTPScan: true,
	ProducerHAProxyRewritten: true,
}

// ProducerWritableLog reports whether p reads addresses someone other than
// the client can choose: a syslog file a local user can write, or haproxy's
// rewritten log.
func ProducerWritableLog(p admission.ProducerID) bool { return writableLogProducers[p] }

// UnpositionedObservation names a line read without its position: nothing,
// except that a log any local user can write still names its producer, so
// the line alerts but never acts.
func UnpositionedObservation(p admission.ProducerID) alert.Observation {
	if writableLogProducers[p] {
		return alert.Observation{Producer: string(p)}
	}
	return alert.Observation{}
}

// UnverifiedAddress reports whether a finding of check stamped by producer
// cannot attest its address: a syslog file producer stamped it, or no
// producer was recorded for a check one of them emits, as stored evidence
// older than the producer record looks.
func UnverifiedAddress(check, producer string) bool {
	if writableLogProducers[admission.ProducerID(producer)] {
		return true
	}
	if producer != "" {
		return false
	}
	// Persisted names must follow the same aliases as AddressEvidence;
	// otherwise a renamed syslog check regains authority after restore.
	check = config.CanonicalCheckName(check)
	for _, p := range producerTable {
		// haproxy's log was never read before findings named a producer.
		if p.Spec.ID != ProducerHAProxyRewritten && writableLogProducers[p.Spec.ID] && slices.Contains(p.Spec.Checks, check) {
			return true
		}
	}
	return false
}

// ProducerTable returns a copy of the producer table.
func ProducerTable() []ProducerEntry {
	out := make([]ProducerEntry, len(producerTable))
	for i, p := range producerTable {
		out[i] = p
		out[i].Spec.Checks = slices.Clone(p.Spec.Checks)
		out[i].Spec.Claims = slices.Clone(p.Spec.Claims)
	}
	return out
}

// derivedEntries bind each derived entry to the root checks it may answer
// again. A derived response never mints evidence of its own: it carries a
// root a producer of the table minted.
var derivedEntries = []admission.ProducerSpec{
	{ID: "mail_subnet", Entry: admission.EntryMailSubnet, Observation: admission.ObservationLogCursor,
		Checks: []string{"mail_subnet_spray", "smtp_subnet_spray"}},
	{ID: "asn_crawl", Entry: admission.EntryASNCrawl, Observation: admission.ObservationScanPass,
		Checks: []string{"http_asn_crawl"}},
}

// DerivedEntries returns the derived entries' producer specs. A challenge
// timeout answers the checks routed to the challenge; central intel and
// incidents answer the published checks that observe a local attack; a
// netblock range answers the root of any address block it counts, which a
// subnet summary never is.
func DerivedEntries() []admission.ProducerSpec {
	var published, challenged, counted []string
	seen := map[string]bool{}
	for _, p := range producerTable {
		for _, check := range p.Spec.Checks {
			if seen[check] {
				continue
			}
			seen[check] = true
			if ResponsePolicyFor(check).ChallengeFirst {
				challenged = append(challenged, check)
			}
			if _, pol, ok := AdmissionPolicy(check); ok && pol.Family.LocalAttack() {
				published = append(published, check)
			}
			if ResponsePolicyFor(check).Subnet == 0 {
				counted = append(counted, check)
			}
		}
	}
	out := []admission.ProducerSpec{
		{ID: "challenge_timeout", Entry: admission.EntryChallengeTimeout, Observation: admission.ObservationEventSeq, Checks: challenged},
		{ID: "central", Entry: admission.EntryCentral, Observation: admission.ObservationEventSeq, Checks: slices.Clone(published)},
		{ID: "incident", Entry: admission.EntryIncident, Observation: admission.ObservationEventSeq, Checks: slices.Clone(published)},
		{ID: "incident_spray", Entry: admission.EntryIncidentSpray, Observation: admission.ObservationEventSeq, Checks: slices.Clone(published)},
		{ID: "netblock", Entry: admission.EntryNetblock, Observation: admission.ObservationEventSeq, Checks: counted},
	}
	for _, spec := range derivedEntries {
		spec.Checks = slices.Clone(spec.Checks)
		out = append(out, spec)
	}
	return out
}

// ProducerParser returns the parser a producer's observations name.
func ProducerParser(id admission.ProducerID) (admission.ParserRef, bool) {
	for _, p := range producerTable {
		if p.Spec.ID == id {
			return p.Parser, true
		}
	}
	return admission.ParserRef{}, false
}

// ProducerAttribution returns the kinds a producer's parsers read addresses
// by, none for an unknown producer.
func ProducerAttribution(id admission.ProducerID) admission.AttributionSet {
	for _, p := range producerTable {
		if p.Spec.ID == id {
			return p.Spec.Attribution
		}
	}
	return 0
}
