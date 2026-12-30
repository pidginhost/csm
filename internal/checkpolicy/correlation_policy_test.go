package checkpolicy

import (
	"sort"
	"strings"
	"sync"
	"testing"
)

func TestEveryCheckIsClassified(t *testing.T) {
	if err := validateCorrelationPolicy(checkRegistry); err != nil {
		t.Fatal(err)
	}
	for _, c := range checkRegistry {
		if c.Correlation == CorrelationUnclassified {
			t.Errorf("%s: unclassified; set Correlation in registry.go", c.Name)
		}
	}
}

func namesWithClass(class CorrelationClass) []string {
	var out []string
	for _, c := range checkRegistry {
		if c.Correlation == class {
			out = append(out, c.Name)
		}
	}
	sort.Strings(out)
	return out
}

func TestMalwareArtifactSetIsPinned(t *testing.T) {
	want := "backdoor_binary,new_executable_in_config,new_webshell_file,webshell"
	if got := strings.Join(namesWithClass(CorrelationMalwareArtifact), ","); got != want {
		t.Fatalf("malware artifact set %q, want %q; widening cross_account_malware is a separate decision", got, want)
	}
}

func TestDerivedSetIsPinned(t *testing.T) {
	if got := strings.Join(namesWithClass(CorrelationDerived), ","); got != "coordinated_attack,cross_account_malware" {
		t.Fatalf("derived set %q", got)
	}
	if got := strings.Join(DerivedCorrelationChecks(), ","); got != "coordinated_attack,cross_account_malware" {
		t.Fatalf("DerivedCorrelationChecks() = %q", got)
	}
	if !IsDerivedCorrelationCheck("coordinated_attack") || !IsDerivedCorrelationCheck("cross_account_malware") {
		t.Fatal("derived names not recognised")
	}
	if IsDerivedCorrelationCheck("webshell") || IsDerivedCorrelationCheck("nope") || IsDerivedCorrelationCheck("") {
		t.Fatal("non-derived names recognised as derived")
	}
	out := DerivedCorrelationChecks()
	out[0] = "mutated"
	if DerivedCorrelationChecks()[0] == "mutated" {
		t.Fatal("DerivedCorrelationChecks() exposes shared memory")
	}
}

// Independent positive and negative pins: a test that only compares two
// registry-derived sets cannot detect a wrong assignment.
func TestClassificationExamples(t *testing.T) {
	eligible := []string{
		"db_rogue_admin", "joomla_admin_injection", "drupal_admin_injection",
		"magento_admin_injection", "opencart_admin_injection",
		"db_malicious_event", "db_malicious_function", "db_malicious_procedure", "db_malicious_trigger",
		"suspicious_crontab", "backdoor_port", "backdoor_port_outbound", "bad_asn_outbound", "c2_connection",
		"mail_account_compromised", "phishing_page", "htaccess_injection", "yara_match_scheduled",
		"db_stored_code_execution", "email_php_relay_abuse",
	}
	for _, name := range eligible {
		info, ok := LookupCheck(name)
		if !ok {
			t.Errorf("%s not registered", name)
			continue
		}
		if !SecurityEventEligible(name) || info.Correlation == CorrelationMalwareArtifact {
			t.Errorf("%s should be a plain security event, got class %d", name, info.Correlation)
		}
	}
	ignored := map[string]string{
		"db_content_scan_incomplete":  ReasonSelfHealth,
		"db_siteurl_invalid":          ReasonPosture,
		"admin_cross_account_overlap": ReasonAccountAggregate,
		"bulk_password_change":        ReasonAccountAggregate,
		"shadow_change":               ReasonHostScope,
		"root_password_change":        ReasonHostScope,
		"email_malware":               ReasonAttackerSide,
		"email_phishing_content":      ReasonAttackerSide,
		"php_config_change":           ReasonPosture,
		"php_config_realtime":         ReasonPosture,
		"hardening_regression":        ReasonPosture,
		"java_runtime_exposure":       ReasonPosture,
		"os_security_updates":         ReasonPosture,
		"os_security_updates_unknown": ReasonSelfHealth,
		"kernel_reboot_pending":       ReasonPosture,
		"email_mail_filters":          ReasonSelfHealth,
		"database_dump":               ReasonInformational,
		"suspicious_file":             ReasonHostScope,
		"wp_login_bruteforce":         ReasonAttackerSide,
		"ip_reputation":               ReasonAttackerSide,
		"perf_load":                   ReasonPerformance,
		"kernel_module":               ReasonHostScope,
		"cpanel_login":                ReasonInformational,
		"auto_block":                  ReasonResponse,
		"test_alert":                  ReasonInformational,
	}
	for name, reason := range ignored {
		info, ok := LookupCheck(name)
		if !ok {
			t.Errorf("%s not registered", name)
			continue
		}
		if info.Correlation != CorrelationIgnored || info.CorrelationReason != reason {
			t.Errorf("%s: got class %d reason %q, want Ignored/%s", name, info.Correlation, info.CorrelationReason, reason)
		}
		if SecurityEventEligible(name) {
			t.Errorf("%s must not be eligible", name)
		}
	}
	if SecurityEventEligible("not_a_check") || SecurityEventEligible("") {
		t.Error("unknown names are never eligible")
	}
	if SecurityEventEligible("coordinated_attack") || SecurityEventEligible("cross_account_malware") {
		t.Error("derived names are never eligible")
	}
}

func TestAttributionGapsArePinned(t *testing.T) {
	gaps := map[string]string{
		"mail_per_account": GapEnvelopeSender,
	}
	for _, c := range checkRegistry {
		if want := gaps[c.Name]; c.CorrelationGap != want {
			t.Errorf("%s: gap %q, want %q", c.Name, c.CorrelationGap, want)
		}
	}
	for name := range gaps {
		if !SecurityEventEligible(name) {
			t.Errorf("%s: a documented gap must not remove eligibility", name)
		}
	}
}

func TestValidateCorrelationPolicyRejects(t *testing.T) {
	extended := append(append([]CheckInfo(nil), checkRegistry...), CheckInfo{Name: "zz_new_check", Category: CategoryWeb})
	if err := validateCorrelationPolicy(extended); err == nil || !strings.Contains(err.Error(), "zz_new_check") {
		t.Fatalf("expected diagnostic naming zz_new_check, got %v", err)
	}
	bad := map[string]CheckInfo{
		"free-text reason":   {Name: "a", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: "because"},
		"blank reason":       {Name: "b", Category: CategoryWeb, Correlation: CorrelationIgnored},
		"reason on eligible": {Name: "c", Category: CategoryWeb, Correlation: CorrelationSecurityEvent, CorrelationReason: ReasonPosture},
		"reason on malware":  {Name: "d", Category: CategoryWeb, Correlation: CorrelationMalwareArtifact, CorrelationReason: ReasonPosture},
		"reason on derived":  {Name: "e", Category: CategoryWeb, Correlation: CorrelationDerived, CorrelationReason: ReasonPosture},
		"unknown enum":       {Name: "f", Category: CategoryWeb, Correlation: CorrelationClass(99)},
		"gap on ignored":     {Name: "g", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture, CorrelationGap: GapEnvelopeSender},
		"gap on derived":     {Name: "h", Category: CategoryWeb, Correlation: CorrelationDerived, CorrelationGap: GapEnvelopeSender},
		"unknown gap":        {Name: "i", Category: CategoryWeb, Correlation: CorrelationSecurityEvent, CorrelationGap: "made-up"},
	}
	for name, entry := range bad {
		err := validateCorrelationPolicy([]CheckInfo{entry})
		if err == nil {
			t.Errorf("%s: entry %+v accepted", name, entry)
			continue
		}
		if !strings.Contains(err.Error(), `"`+entry.Name+`"`) {
			t.Errorf("%s: diagnostic %q does not name the check", name, err)
		}
	}
	// A recognised gap on the wrong check, or a missing required gap, is a
	// policy error even though the shape validator accepts it.
	wrong := append([]CheckInfo(nil), checkRegistry...)
	for i := range wrong {
		switch wrong[i].Name {
		case "webshell_realtime":
			wrong[i].CorrelationGap = GapEnvelopeSender
		case "mail_per_account":
			wrong[i].CorrelationGap = ""
		}
	}
	if err := checkRequiredGaps(wrong); err == nil {
		t.Fatal("wrong and missing gaps accepted")
	}
	if err := checkRequiredGaps(checkRegistry); err != nil {
		t.Fatal(err)
	}
}

// checkRequiredGaps is the test-side statement of which checks carry which
// gap; it mirrors TestAttributionGapsArePinned for copied inputs.
func checkRequiredGaps(entries []CheckInfo) error {
	required := map[string]string{
		"mail_per_account": GapEnvelopeSender,
	}
	for _, c := range entries {
		if want := required[c.Name]; c.CorrelationGap != want {
			return &gapMismatch{name: c.Name, got: c.CorrelationGap, want: want}
		}
	}
	return nil
}

type gapMismatch struct{ name, got, want string }

func (g *gapMismatch) Error() string {
	return "check " + g.name + ": gap " + g.got + ", want " + g.want
}

func TestCorrelationIndexIsImmutableAndConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !SecurityEventEligible("webshell") || IsDerivedCorrelationCheck("webshell") {
				t.Error("concurrent lookup disagrees")
			}
			d := DerivedCorrelationChecks()
			d[0] = "x"
		}()
	}
	wg.Wait()
	if DerivedCorrelationChecks()[0] != "coordinated_attack" {
		t.Fatal("derived list mutated through a caller-owned copy")
	}
}
