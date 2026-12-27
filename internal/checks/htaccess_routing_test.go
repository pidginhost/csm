package checks

import "testing"

func TestHtaccessKeepsDefensiveRulesAndRedirectSources(t *testing.T) {
	for _, rule := range []string{
		"RedirectMatch 301 https://old.xyz/ /new",
		"RedirectMatch 410 https://old.xyz/",
		"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ /blocked [Forbidden,L]",
		"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ /gone [Gone]",
		"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ /gone [R=410,L]",
		"RewriteRule ^ https://old.xyz/ [F]",
	} {
		if findings, ranges := AuditHtaccessContent("/home/alice/public_html/.htaccess", []byte(rule+"\n")); len(findings)+len(ranges) != 0 {
			t.Errorf("%q: got %v, ranges %v", rule, findings, ranges)
		}
	}
}

func TestHtaccessQuotedExtensionLists(t *testing.T) {
	const root = "/home/alice/public_html/"
	for _, line := range []string{
		`"AddHandler""application/x-httpd-php"".jpg"`,
		`AddType "application/x-httpd-php"".php"".jpg"`,
	} {
		body := []byte(line + "\n")
		if !parsePHPHandlerDirectives(body).executes("x.jpg") {
			t.Errorf("%s did not enable PHP scanning", line)
		}
		findings, _ := AuditHtaccessContent(root+".htaccess", body)
		if countByCheck(findings, "htaccess_injection") != 1 {
			t.Errorf("%s did not report a remap", line)
		}
		if len(detectPHPInUploads(body, root+"uploads/.htaccess")) != 1 {
			t.Errorf("%s did not report PHP in uploads", line)
		}
	}
}

func TestHtaccessDoesNotOrphanConditionAcrossOptionalModule(t *testing.T) {
	const body = "RewriteCond %{HTTPS} off\n<IfModule mod_example.c>\nRewriteRule ^ https://pharma.xyz/ [L]\n</IfModule>\nRewriteRule ^ /secure [L]\n"
	const path = "/home/alice/public_html/.htaccess"
	findings, ranges := AuditHtaccessContent(path, []byte(body))
	if countByCheck(findings, "htaccess_spam_redirect") != 1 || len(ranges) != 0 {
		t.Errorf("want report only, got %v, ranges %v", findings, ranges)
	}
	if cleaned, _, err := cleanHtaccessContent(path, []byte(body), nil); err == nil {
		t.Errorf("ambiguous routing cleaned to %q", cleaned)
	}
}

func TestHtaccessConditionCanSkipAnOptionalRule(t *testing.T) {
	const body = "RewriteCond %{HTTPS} off\n<IfModule mod_example.c>\nRewriteRule ^ /local [L]\n</IfModule>\nRewriteRule ^ https://pharma.xyz/ [L]\nRewriteRule ^ /secure [L]\n"
	findings, ranges := AuditHtaccessContent("/home/alice/public_html/.htaccess", []byte(body))
	if countByCheck(findings, "htaccess_spam_redirect") != 1 || len(ranges) != 0 {
		t.Errorf("want report only, got %v, ranges %v", findings, ranges)
	}
}
