package checks

import (
	"os"
	"testing"
)

func TestCleanPreservesTemplateOutputAndComments(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	const prefix = "<?php get_header(); ?>\n<main>page</main>\n"
	const comment = "<?php // See https://pastebin.com/raw/example\nget_footer();\n"
	const prose = "<?php echo 'site'; ?>Use base64_decode() to read this field.\n"
	const output = "<?php echo 'site'; ?>  \r\n\r\n"
	for _, tc := range []struct{ tail, keep string }{
		{comment, comment},
		{prose, prose},
		{output + "<?php @system($_GET['c']);\n", output},
	} {
		path := writeTempPHP(t, injectedSite(tc.tail))
		want := prefix + tc.keep
		if result := CleanInfectedFile(path); !result.Cleaned {
			t.Fatalf("clean failed: %+v", result)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("got %q, %v, want %q", got, err, want)
		}
	}
}

func TestCleanRefusesMixedOrUnjudgedPHP(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	for name, input := range map[string]string{
		"computed command":    injectedSite("<?php exec($command);\n"),
		"mixed inline call":   "<?php\necho 'site';\n\neval(base64_decode($value)); get_footer(); // footer after call\n",
		"mixed block":         injectedSite("<?php get_footer(); exec($command);\n"),
		"template branch":     injectedSite("<?php if ($enabled) { system($command); }\n"),
		"earlier block":       injectedSite("<?php include $widget; ?>\n<?php get_footer();\n"),
		"indirect call":       "<?php\n@include('/tmp/x.php');\nfunction a(){ b(); } function b(){ include $GLOBALS['widget']; } a();\n",
		"blank before footer": "<?php\n@include('/tmp/x.php');\necho 'site';\n\nget_footer();\neval(base64_decode($value));\n",
	} {
		t.Run(name, func(t *testing.T) { requireCleanRefused(t, input) })
	}
}

func TestContentVersionsCoverPHPAnalysisAndRemaps(t *testing.T) {
	if ContentLogicVersion < 5 || ContentScannerVersion < 5 {
		t.Fatalf("stale detection version %s", ContentDetectionVersion())
	}
}

func TestCleanKeepsInlineExamples(t *testing.T) {
	const example = "eval(base64_decode('QUJDRGVmZ2hpams1Njc4OTAQUJDRGVmZ2hpams1Njc4OTA'));\n"
	for _, content := range []string{
		"<?php get_header(); ?>\n<pre>\n" + example + "</pre>\n",
		"<?php\necho <<<PAGE\n" + example + "PAGE;\n",
		"<?php\n/*\n" + example + "*/\nget_footer();\n",
	} {
		if got, _, err := surgicalClean([]byte(content)); err == nil {
			t.Errorf("changed an example to %q", got)
		}
	}
}
