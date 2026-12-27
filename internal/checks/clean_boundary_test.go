package checks

import (
	"strings"
	"testing"
)

func TestSurgicalCleanRequiresIsolatedStatements(t *testing.T) {
	double := "base64_decode(base64_decode('" + strings.Repeat("QUJDREVGRw==", 10) + "'))"
	const chain = "chr(65).chr(66).chr(67).chr(68).chr(69)"
	for name, body := range map[string]string{
		"include beside setting":  "@include('/tmp/x.php'); $title = 'Shop';",
		"include in string":       "$title = 'Shop\n@include(\"/tmp/x.php\");\nSale';",
		"include in heredoc":      "$title = <<<PAGE\n@include('/tmp/x.php');\nPAGE;",
		"include under condition": "if ($open)\n@include('/tmp/x.php');",
		"decoded setting":         "$title = " + double + ";",
		"mixed includes":          "@include('/tmp/x.php'); @include('header.php');",
		"packed data with call":   "$title = pack('H*', $_GET['title']); eval($title);",
		"shared line":             "eval(" + double + "); $title = 'Shop';",
		"two blocks":              "eval(" + double + "); ?> title <?php $title = 'Shop';",
		"string":                  "$title = \"eval(" + double + ");\";",
		"comment":                 "$title = 'Shop'; // eval(" + double + ");",
		"page text":               "?>eval(" + double + ");<?php $title = 'Shop';",
		"chain beside setting":    "$title = 'Shop'; eval(" + chain + ");",
		"chain in expression":     "$title =\neval(" + chain + ");",
		"reassigned table":        "function f($s, $cb) {\n$t = " + chain + ";\n$s = strtr($s, $t, 'abcde');\n$t = $cb;\nreturn $t($s);\n}",
		"packed data":             "$title = pack('H*', $_GET['title']);",
		"hex beside setting":      `$title = 'Shop'; $GLOBALS["\x61\x64\x6d\x69"] = eval($q);`,
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php\n" + body + "\necho $title;\n" + remoteLoaderLine + "\n"
			got, _, err := surgicalClean([]byte(src))
			if err != nil && !strings.Contains(err.Error(), "manual review required") {
				t.Fatalf("unexpected refusal: %v", err)
			}
			if err == nil && got != strings.TrimSuffix(src, remoteLoaderLine+"\n") {
				t.Fatalf("unrelated code changed: %q", got)
			}
		})
	}
}

func TestSurgicalCleanRequiresRealBlockBoundary(t *testing.T) {
	payload := "'" + strings.Repeat("QUJDREVGRw==", 12) + "'"
	for name, src := range map[string]string{
		"close tag in comment":  "<?php eval(base64_decode(" + payload + ")); /* ?><?php echo 1; */ echo 'site';",
		"second tag is text":    "<?php eval(base64_decode(" + payload + ")); ?><?phpExample\n",
		"underscore setting":    "<?php $_title = 'hello'; eval(base64_decode(" + payload + ")); ?><?php echo $_title;",
		"assignment in call":    "<?php eval($title = base64_decode(" + payload + ")); ?><?php echo $title;",
		"setting used later":    "<?php $title = base64_decode(" + payload + "); eval($title); ?><?php echo $title;",
		"include before review": "<?php\n@include(base64_decode(" + payload + "));\nwp_set_current_user(1); ?><?php echo 'site';",
		"blank line in page":    "<?php echo 'site'; ?>\n<p>Example</p>\n\n$v = base64_decode('x'); eval($v);\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, _, err := surgicalClean([]byte(src))
			if err == nil {
				t.Fatalf("unsafe clean: %q", got)
			}
		})
	}
}

func TestSurgicalCleanKeepsOutputAroundFirstBlock(t *testing.T) {
	injection := "<?php eval(base64_decode('" + strings.Repeat("QUJDREVGRw==", 12) + "')); ?>"
	const site = "<?PHP echo 'site';"
	for gap, output := range map[string]string{"   ": "   ", "\n\n": "\n", "\r\n\t": "\t"} {
		src := " \t" + injection + gap + site
		want := " \t" + output + site
		got, _, err := surgicalClean([]byte(src))
		if err != nil || got != want {
			t.Errorf("gap %q: got %q, err %v, want %q", gap, got, err, want)
		}
	}
}

func TestSurgicalCleanKeepsOutputBeforeLastBlock(t *testing.T) {
	const site = "<?php echo 'site'; ?><p>Type <? here</p>"
	got, _, err := surgicalClean([]byte(site + "<?php eval(base64_decode('QUJD'));"))
	if err == nil || !strings.Contains(err.Error(), "manual review required") {
		t.Fatalf("ambiguous page content: got %q, err %v", got, err)
	}
}
