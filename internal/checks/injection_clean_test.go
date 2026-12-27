package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withQuarantineDirT redirects quarantineDir for any test (linux or
// macOS). Distinct from withQuarantineDir (linux test file) to avoid
// duplicate symbol errors.
func withQuarantineDirT(t *testing.T, dir string) {
	t.Helper()
	old := quarantineDir
	quarantineDir = dir
	t.Cleanup(func() { quarantineDir = old })
}

func writeTempPHP(t *testing.T, content string) string {
	t.Helper()
	tmp := t.TempDir()
	path := filepath.Join(tmp, "victim.php")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCleanInfectedFileMissingFileReturnsError(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	res := CleanInfectedFile("/nonexistent/path/file.php")
	if res.Cleaned || !strings.Contains(res.Error, "cannot read file") {
		t.Errorf("expected read error, got %+v", res)
	}
}

// X5 regression: an attacker who controls the parent directory can swap
// the path for a symlink between detection and CleanInfectedFile's read.
// The cleaner must refuse the open instead of following the link, so
// neither the read of the link target nor the cleaned-content writeback
// ever touches a root-readable / root-writable file outside the user's
// home.
func TestCleanInfectedFileRefusesSymlinkSwap(t *testing.T) {
	qDir := t.TempDir()
	withQuarantineDirT(t, qDir)

	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.php")
	secret := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secret, []byte("SHADOW-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, victim); err != nil {
		t.Skipf("symlink not supported on this fs: %v", err)
	}

	res := CleanInfectedFile(victim)
	if res.Cleaned {
		t.Errorf("symlink target must not be cleaned, got %+v", res)
	}
	if res.Error == "" {
		t.Errorf("expected error refusing symlink, got %+v", res)
	}

	// Secret content must not appear in any backup file.
	if res.BackupPath != "" {
		if data, err := os.ReadFile(res.BackupPath); err == nil {
			if strings.Contains(string(data), "SHADOW-DATA") {
				t.Errorf("symlink target leaked into backup %s", res.BackupPath)
			}
		}
	}
	if err := filepath.Walk(qDir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if strings.HasSuffix(p, ".meta") {
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr == nil && strings.Contains(string(data), "SHADOW-DATA") {
			t.Errorf("symlink target leaked into quarantine file %s", p)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Secret must remain unmodified.
	if data, err := os.ReadFile(secret); err != nil || string(data) != "SHADOW-DATA" {
		t.Errorf("secret tampered with: data=%q err=%v", string(data), err)
	}
}

// X5: CleanInfectedFile must refuse non-regular targets (directories,
// fifos, device nodes). The detector only flags regular files, so a
// non-regular shape at clean time means the path was swapped.
func TestCleanInfectedFileRefusesDirectory(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	dir := t.TempDir()
	res := CleanInfectedFile(dir)
	if res.Cleaned {
		t.Errorf("directory must not be cleaned, got %+v", res)
	}
	if res.Error == "" {
		t.Errorf("expected error refusing non-regular target")
	}
}

func TestCleanInfectedFileRefusesSymlinkedParent(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())

	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "victim.php")
	original := "<?php\n@include(\"/tmp/payload.txt\");\necho 'outside';\n"
	if err := os.WriteFile(outsideFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(root, "site")
	if err := os.Symlink(outside, linkParent); err != nil {
		t.Skipf("symlink not supported on this fs: %v", err)
	}

	res := CleanInfectedFile(filepath.Join(linkParent, "victim.php"))
	if res.Cleaned {
		t.Fatalf("symlinked parent must not be cleaned, got %+v", res)
	}
	if res.Error == "" {
		t.Fatalf("expected refusal for symlinked parent")
	}
	got, err := os.ReadFile(outsideFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != original {
		t.Fatalf("outside file was modified through symlinked parent:\n%s", got)
	}
}

func TestCleanInfectedFilePreservesSpecialModeBits(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	path := writeTempPHP(t, "<?php\n@include(\"/tmp/payload.txt\");\necho 'app';\n")
	mode := os.FileMode(0o755) | os.ModeSticky
	if err := os.Chmod(path, mode); err != nil {
		t.Skipf("special mode bit not supported on this fs: %v", err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode()&os.ModeSticky == 0 {
		t.Skip("filesystem did not preserve sticky bit on regular file")
	}

	res := CleanInfectedFile(path)
	if !res.Cleaned {
		t.Fatalf("expected cleaned, got %+v", res)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode()&os.ModeSticky == 0 {
		t.Fatalf("sticky bit was not preserved: mode=%v", after.Mode())
	}
	if after.Mode().Perm() != 0o755 {
		t.Fatalf("permissions = %v, want 0755", after.Mode().Perm())
	}
}

func TestWriteCleanedFileAtomicRefusesTargetSwap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "victim.php")
	original := "<?php\n@include(\"/tmp/payload.txt\");\necho 'app';\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	target, err := openCleanTarget(path)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()

	if removeErr := os.Remove(path); removeErr != nil {
		t.Fatal(removeErr)
	}
	replacement := "<?php\necho 'replacement';\n"
	if writeErr := os.WriteFile(path, []byte(replacement), 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}

	if cleanErr := writeCleanedFileAtomic(target, []byte("<?php\necho 'app';\n")); cleanErr == nil {
		t.Fatal("expected refusal after target inode swap")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != replacement {
		t.Fatalf("replacement was overwritten: %q", got)
	}
}

func TestCleanInfectedFileNoInjectionsReturnsError(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	path := writeTempPHP(t, "<?php\n// clean code\necho 'hello world';\n")

	res := CleanInfectedFile(path)
	if res.Cleaned {
		t.Errorf("clean file should not report Cleaned=true, got %+v", res)
	}
	if !strings.Contains(res.Error, "no known injection patterns") {
		t.Errorf("expected 'no known injection patterns' error, got %+v", res)
	}
	// Backup should have been written even though clean failed.
	if res.BackupPath == "" {
		t.Error("backup path should be populated even when no patterns found")
	}
	if _, err := os.Stat(res.BackupPath); err != nil {
		t.Errorf("backup file should exist: %v", err)
	}
}

func TestCleanInfectedFileRemovesIncludeInjection(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	content := "<?php\n@include(\"/tmp/payload.txt\");\necho 'app';\n"
	path := writeTempPHP(t, content)

	res := CleanInfectedFile(path)
	if !res.Cleaned {
		t.Fatalf("expected cleaned, got %+v", res)
	}
	if len(res.Removals) == 0 {
		t.Error("expected at least one removal")
	}
	cleaned, _ := os.ReadFile(path)
	if strings.Contains(string(cleaned), "@include") {
		t.Errorf("@include should be stripped:\n%s", cleaned)
	}
	if !strings.Contains(string(cleaned), "echo 'app'") {
		t.Errorf("legitimate code should be preserved:\n%s", cleaned)
	}
}

func TestCleanInfectedFileRemovesAppendInjectionAfterCloseTag(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	// Legitimate file ending with ?>, then a second <?php block appended.
	// removeAppendInjection scans content after the LAST ?> — so we must NOT
	// have a second ?> after the malicious payload.
	content := "<?php\necho 'legit content here';\n?>\n<?php @system($_GET['c']);\n"
	path := writeTempPHP(t, content)

	res := CleanInfectedFile(path)
	if !res.Cleaned {
		t.Fatalf("expected cleaned, got %+v", res)
	}
	cleaned, _ := os.ReadFile(path)
	cs := string(cleaned)
	if strings.Contains(cs, "@system") {
		t.Errorf("appended @system should be stripped:\n%s", cs)
	}
	if !strings.Contains(cs, "legit content here") {
		t.Errorf("legitimate code should be preserved:\n%s", cs)
	}
}

func TestCleanInfectedFileRemovesChrChain(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	// chr() chain on standalone line — at least 5 chr() calls concatenated.
	chrLine := strings.Repeat("chr(115).", 6) + "chr(116);"
	// Pad with junk so the line passes the >80-char gate via removeMultiLayerBase64
	// path (chrChain regex itself has no length gate but the function does).
	content := "<?php\n" +
		"// legit header comment that should survive cleaning operations safely\n" +
		"$x = " + chrLine + " eval($x); // long padding to ensure >80 char detection threshold met\n" +
		"echo 'app body';\n"
	path := writeTempPHP(t, content)

	res := CleanInfectedFile(path)
	if !res.Cleaned {
		t.Fatalf("expected cleaned, got %+v", res)
	}
	cleaned, _ := os.ReadFile(path)
	cs := string(cleaned)
	if strings.Contains(cs, "chr(115).chr(115)") {
		t.Errorf("chr() chain should be stripped:\n%s", cs)
	}
	if !strings.Contains(cs, "echo 'app body'") {
		t.Errorf("legitimate code preserved:\n%s", cs)
	}
}

func TestCleanInfectedFileRemovesSplitChrChainStatement(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	content := "<?php\n" +
		"function run_it($c) {\n" +
		"$fn =\n" +
		"chr(115)\n" +
		".chr(121)\n" +
		".chr(115)\n" +
		".chr(116)\n" +
		".chr(101)\n" +
		".chr(109)\n" +
		";\n" +
		"return $fn($c);\n}\n" +
		"echo 'app body';\n"
	path := writeTempPHP(t, content)

	res := CleanInfectedFile(path)
	if !res.Cleaned {
		t.Fatalf("expected cleaned, got %+v", res)
	}
	cleaned, _ := os.ReadFile(path)
	cs := string(cleaned)
	if strings.Contains(cs, "$fn =") || strings.Contains(cs, "chr(115)") {
		t.Errorf("split chr() statement should be stripped:\n%s", cs)
	}
	if !strings.Contains(cs, "echo 'app body'") {
		t.Errorf("legitimate code should be preserved:\n%s", cs)
	}
}

func TestCleanInfectedFileBackupHasMetaSidecar(t *testing.T) {
	qdir := t.TempDir()
	withQuarantineDirT(t, qdir)
	path := writeTempPHP(t, "<?php\n@include(\"/tmp/x\");\necho 'site';\n")

	res := CleanInfectedFile(path)
	if !res.Cleaned {
		t.Fatalf("expected cleaned, got %+v", res)
	}
	if _, err := os.Stat(res.BackupPath + ".meta"); err != nil {
		t.Errorf(".meta sidecar should exist next to backup: %v", err)
	}
}

func TestShouldCleanInsteadOfQuarantine(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/home/u/public_html/wp-includes/post.php", true},
		{"/home/u/public_html/wp-admin/options.php", true},
		{"/home/u/public_html/wp-content/plugins/foo/foo.php", true},
		{"/home/u/public_html/wp-content/themes/twenty/index.php", true},
		// Webshell name in a plugin dir → still quarantine (don't preserve).
		{"/home/u/public_html/wp-content/plugins/foo/c99.php", false},
		// Standalone files outside WP → quarantine.
		{"/home/u/public_html/dropper.php", false},
		{"/tmp/evil.php", false},
	}
	for _, c := range cases {
		if got := ShouldCleanInsteadOfQuarantine(c.path); got != c.want {
			t.Errorf("ShouldCleanInsteadOfQuarantine(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestFormatCleanResult(t *testing.T) {
	cases := []struct {
		name    string
		in      CleanResult
		mustHas []string
	}{
		{
			name:    "error",
			in:      CleanResult{Path: "/x/y.php", Error: "boom"},
			mustHas: []string{"FAILED", "/x/y.php", "boom"},
		},
		{
			name:    "noop",
			in:      CleanResult{Path: "/x/y.php"},
			mustHas: []string{"No changes made", "/x/y.php"},
		},
		{
			name: "cleaned",
			in: CleanResult{
				Path: "/x/y.php", Cleaned: true,
				BackupPath: "/q/y.php",
				Removals:   []string{"removed @include injection: @include(\"/tmp/x\")"},
			},
			mustHas: []string{"CLEANED", "/x/y.php", "Backup:", "/q/y.php", "removed @include"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := FormatCleanResult(c.in)
			for _, s := range c.mustHas {
				if !strings.Contains(got, s) {
					t.Errorf("output missing %q:\n%s", s, got)
				}
			}
		})
	}
}

func TestShannonEntropyBoundaries(t *testing.T) {
	if got := shannonEntropy(""); got != 0 {
		t.Errorf("empty string entropy should be 0, got %v", got)
	}
	if got := shannonEntropy("aaaa"); got != 0 {
		t.Errorf("uniform string entropy should be 0, got %v", got)
	}
	// Random-ish content should have entropy > 2.
	if got := shannonEntropy("abcdefghijklmnop"); got < 2 {
		t.Errorf("varied string entropy should be > 2, got %v", got)
	}
}

// An attacker drops a file whose scanned windows match a malware signature,
// then pads it to many gigabytes. CleanInfectedFile runs as root and
// previously did io.ReadAll on the whole file, then strings.Split + multiple
// regex passes, multiplying that into an OOM that kills the daemon. The size
// guard must refuse to read an oversized file so auto-response falls back to
// quarantine-by-rename, which never reads content.
func TestCleanInfectedFileRefusesOversizedFile(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())

	old := cleanMaxFileSize
	cleanMaxFileSize = 1024
	t.Cleanup(func() { cleanMaxFileSize = old })

	tmp := t.TempDir()
	path := filepath.Join(tmp, "big.php")
	payload := []byte("<?php @include(base64_decode('aaaa')); ")
	payload = append(payload, make([]byte, int(cleanMaxFileSize)+1)...)
	if err := os.WriteFile(path, payload, 0644); err != nil {
		t.Fatal(err)
	}

	res := CleanInfectedFile(path)
	if res.Cleaned {
		t.Fatalf("oversized file must not be cleaned, got %+v", res)
	}
	if !strings.Contains(res.Error, "too large") {
		t.Fatalf("expected too-large error, got %q", res.Error)
	}
	// Must not have read the file into a backup: no backup written.
	if res.BackupPath != "" {
		t.Fatalf("oversized file must not be backed up, got %q", res.BackupPath)
	}
}

func TestCleanInfectedFileAcceptsFileUnderSizeLimit(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())

	old := cleanMaxFileSize
	cleanMaxFileSize = 4096
	t.Cleanup(func() { cleanMaxFileSize = old })

	// A legitimate-sized file under the cap with an @include injection
	// must still clean, proving the guard is a ceiling, not a blanket
	// refusal.
	path := writeTempPHP(t, "<?php\n@include('/tmp/x');\necho 'hi';\n")
	res := CleanInfectedFile(path)
	if res.Error != "" {
		t.Fatalf("file under cap must clean, got error %q", res.Error)
	}
}

func TestContainsLongEncodedString(t *testing.T) {
	if containsLongEncodedString("short", 100) {
		t.Error("short string should not match minLength=100")
	}
	long := strings.Repeat("Ab12+/", 30)
	if !containsLongEncodedString(long, 100) {
		t.Errorf("180-char base64-like string should match minLength=100")
	}
}

func TestCleanInfectedFileKeepsTemplateTail(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	injection := "<?php eval(base64_decode('" + strings.Repeat("QUJDRGVmZ2hpams1Njc4OTA", 7) + "')); ?>"
	tails := map[string]string{
		"template calls":     "<?php get_sidebar(); get_footer();\n",
		"longer names":       "<?php $fs = get_filesystem($p); curl_exec($ch); get_footer();\n",
		"method call":        "<?php $db->exec('VACUUM'); get_footer();\n",
		"method named exec":  "<?php class Site_DB { public function exec($q) { return self::system($q); } }\n",
		"decoded setting":    "<?php echo base64_decode(get_option('ad_code')); get_footer();\n",
		"text and comment":   "<?php /* eval( */ echo 'system(1)'; get_footer();\n",
		"browser script":     "<script>if (/x/.exec(location.search)) { eval('1'); }</script>\n</body></html>\n",
		"markup about code":  "<p>Use base64_decode() and gzinflate().</p>\n",
		"tag inside literal": "<?php $sample = '?>'; echo base64_decode(get_option('ad_code'));\nget_footer();\n",
	}
	for name, tail := range tails {
		t.Run(name, func(t *testing.T) {
			site := "<?php get_header(); ?>\n<main>page</main>\n" + tail
			path := writeTempPHP(t, injection+site)
			res := CleanInfectedFile(path)
			if !res.Cleaned {
				t.Fatalf("expected cleaned, got %+v", res)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != site {
				t.Fatalf("site code changed:\n%s\nwant:\n%s", got, site)
			}
		})
	}
}

func TestCleanInfectedFileRemovesAppendedCode(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	for _, payload := range []string{
		"<?php @system($_GET['c']);",
		"<?php eval ($code);",
		"<?php /* x */ \\exec('id');",
		"<?= shell_exec('id');",
		"<?php $f = base64_decode('c3lzdGVt'); $f($_POST['c']);",
	} {
		t.Run(payload, func(t *testing.T) {
			path := writeTempPHP(t, "<?php\necho 'site';\n?>\n"+payload+"\n")
			res := CleanInfectedFile(path)
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !res.Cleaned || string(got) != "<?php\necho 'site';\n?>\n" {
				t.Fatalf("result %+v, content %q", res, got)
			}
		})
	}
}

func TestCleanInfectedFileRefusesWhenMalwareRemains(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	unknown := "$g = 'sys' . 'tem';\n$g($_POST['c']);\n"
	for name, content := range map[string]string{
		"only a template tail": "<?php\n" + unknown + "?>\n<p>page</p>\n<?php get_footer();\n",
		"known injection too":  "<?php\n@include(\"/tmp/payload.txt\");\n" + unknown + "echo 'site';\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeTempPHP(t, content)
			res := CleanInfectedFile(path)
			if res.Cleaned || !res.Refused {
				t.Fatalf("result %+v, want a refusal", res)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != content {
				t.Fatalf("refused file changed: %q, %v", got, err)
			}
			if _, err := PreviewCleanInfectedFile(path); err == nil {
				t.Fatal("preview offered a clean that would be refused")
			}
		})
	}
}

// Site code around one known injection, so only the rest decides the outcome.
func injectedSite(rest string) string {
	return "<?php eval(base64_decode('" + strings.Repeat("QUJDRGVmZ2hpams1Njc4OTA", 7) + "')); ?>" +
		"<?php get_header(); ?>\n<main>page</main>\n" + rest
}

func requireCleanRefused(t *testing.T, content string) {
	t.Helper()
	path := writeTempPHP(t, content)
	res := CleanInfectedFile(path)
	if res.Cleaned || !res.Refused || res.WholeFile || !strings.Contains(res.Error, "manual review required") {
		t.Fatalf("result %+v, want a refusal for review", res)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != content {
		t.Fatalf("refused file changed, err %v", err)
	}
}

func TestCleanInfectedFileRefusesUnjudgedTail(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	for _, code := range []string{
		"include $widget;",
		"@include_once($dir . '/footer.php');",
		"include '/tmp/footer.php';",
		"require '/var' . '/tmp/footer.php';",
		"require '/tmp' . DIRECTORY_SEPARATOR . 'footer.php';",
		"require 'zip://footer.zip#footer.php';",
		`include "\x2ftmp\x2ffooter.php";`,
		"include get_option('footer') . '.php';",
		"include 'wp-content/uploads/favicon.ico';",
		"include THEME_PART;",
		"include;",
		"assert($rule);",
		"$f = create_function('$x', $body);",
		"call_user_func($hook, 'id');",
		"\\call_user_func_array($hook, $args);",
		"echo `id`;",
		"file_put_contents($target, $body);",
		"fwrite($handle, $body);",
		"move_uploaded_file($from, $to);",
		"$hook('id');",
		"$hooks['run']('id');",
		"$site->{$hook}('id');",
		"($prefix . 'tem')('id');",
		"'system'('id');",
		"echo \"{$hook('id')}\";",
		"echo \"${system('id')}\";",
		"echo <<<PAGE\n{$list[system('id')]}\nPAGE;\n",
		"$run = new ReflectionFunction($hook);",
		"array_map($hook, $list);",
		"usort($list, $hook);",
	} {
		t.Run(code, func(t *testing.T) {
			requireCleanRefused(t, injectedSite("<?php "+code+"\n"))
			requireCleanRefused(t, injectedSite("<?php "+code+" ?>\n"))
		})
	}
	t.Run("closed command block", func(t *testing.T) {
		requireCleanRefused(t, injectedSite("<?php system('id'); ?>\n"))
	})
}

func TestCleanInfectedFileKeepsJudgedTail(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	for _, code := range []string{
		"include 'footer.php';",
		"include(\"inc/footer.inc\");",
		"require_once dirname(__FILE__) . '/inc/footer.php';",
		"include get_template_directory() . '/parts/footer.php';",
		"require dirname( __FILE__, 2 ) . '/footer.php';",
		"include TEMPLATEPATH . '/footer.php'; get_footer();",
		"include( locate_template( 'parts/footer.php' ) );",
		"if (file_exists('/tmp/maintenance')) { echo 'soon'; } (new Site_Footer())->show();",
		"$total = (int) ($sum / 2); echo \"{$post->title} {$post->link()}\";",
		"echo '`call_user_func($x)` include $x;'; // include $x; `id`",
		"class Loader { function include($x) { return self::copy($x); } }",
		"$loader->include($x); $loader->copy($x);",
	} {
		t.Run(code, func(t *testing.T) {
			for _, end := range []string{"\n", " ?>\n</body>\n"} {
				if end != "\n" && strings.Contains(code, "//") {
					continue
				}
				rest := "<?php " + code + end
				path := writeTempPHP(t, injectedSite(rest))
				if res := CleanInfectedFile(path); !res.Cleaned {
					t.Fatalf("expected cleaned, got %+v", res)
				}
				if got, err := os.ReadFile(path); err != nil || !strings.HasSuffix(string(got), rest) {
					t.Fatalf("site code changed, err %v:\n%s", err, got)
				}
			}
		})
	}
}

// Appended code in a file of one PHP block has no closing tag before it.
func TestCleanInfectedFileJudgesFileOfOneBlock(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	const injected = "@include(\"/tmp/payload.txt\");\n"
	for _, code := range []string{
		"include $widget;",
		"include get_option('footer') . '.php';",
		"$hook('id');",
		"if (true) { include $widget; }" + strings.Repeat("\n$pad = 1;", 20),
		"add_action('init', function () { include $GLOBALS['widget']; });",
		"function load_part() { include $GLOBALS['widget']; }\nLOAD_PART();",
		"new class extends Part { function __construct() { include $this->path; } };",
		"$part = new class($widget) { function __construct($p) { include $p; } };",
		"echo '{'; include $widget; echo '}';",
	} {
		t.Run(code, func(t *testing.T) {
			for _, end := range []string{"\n", "\n?>\n", ""} {
				requireCleanRefused(t, "<?php\n"+injected+"function site() { return 1; }\n"+code+end)
			}
		})
	}
	for _, code := range []string{
		"require_once __DIR__ . '/inc/setup.php';\nadd_action('init', 'site_init');",
		"function load_part($part) { include $part; }\nadd_action('init', 'site_init');",
		"function &load_part(array $a = array()): ?string { echo \"{$a['}']}\"; include $a[0]; }",
		"if (!function_exists('load_part')) { function load_part($part) { include $part; } }",
		"final class Site extends Base implements Part, \\Countable { function run($f) { return $f(); } }",
		"trait Parts { function part($p) { include $p; } }\necho 'site';",
		"enum Part: string { case A = 'a'; function load() { include $this->value; } }",
	} {
		t.Run(code, func(t *testing.T) {
			for _, end := range []string{"\n", "\n?>\n"} {
				path := writeTempPHP(t, "<?php\n"+injected+code+end)
				if res := CleanInfectedFile(path); !res.Cleaned {
					t.Fatalf("expected cleaned, got %+v", res)
				}
				if got, err := os.ReadFile(path); err != nil || string(got) != "<?php\n"+code+end {
					t.Fatalf("site code changed, err %v:\n%s", err, got)
				}
			}
		})
	}
}

// One sign is not enough for quarantine, but it is enough not to call the
// file clean.
func TestCleanInfectedFileRefusesWhenOneIndicatorRemains(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	for _, left := range []string{
		"eval($_POST['c']);",
		"include $_GET['page'];",
		"array_map('system', $list);",
		"system($_GET['c']);",
	} {
		t.Run(left, func(t *testing.T) {
			requireCleanRefused(t, "<?php\n@include(\"/tmp/payload.txt\");\n"+left+"\necho 'site';\n")
		})
	}
}

func TestCleanInfectedFileIgnoresIndicatorsThatRunNothing(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	site := "<?php\n// Release notes: https://pastebin.com/raw/example\necho 'site';\n"
	path := writeTempPHP(t, strings.Replace(site, "\n", "\n@include(\"/tmp/payload.txt\");\n", 1))
	if res := CleanInfectedFile(path); !res.Cleaned {
		t.Fatalf("expected cleaned, got %+v", res)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != site {
		t.Fatalf("content %q, err %v", got, err)
	}
}

func TestCleanInfectedFileJudgesTheMiddleOfALargeFile(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	padding := strings.Repeat("// "+strings.Repeat("x", 60)+"\n", (phpContentReadSize+phpContentTailSize)/64)
	injection := "<?php\n@include(\"/tmp/payload.txt\");\n"
	requireCleanRefused(t, injection+padding+"system($_GET['c']);\n"+padding+"echo 'site';\n")

	// The largest file the analysis reads without a gap is still cleaned.
	site := "<?php\n" + padding[:len(padding)-128] + "echo 'site';\n"
	path := writeTempPHP(t, injection+strings.TrimPrefix(site, "<?php\n"))
	if res := CleanInfectedFile(path); !res.Cleaned {
		t.Fatalf("expected cleaned, got %+v", res)
	}
}

// Whether "<?" opens code depends on the server's short_open_tag setting.
func TestCleanInfectedFileJudgesBothShortTagReadings(t *testing.T) {
	withQuarantineDirT(t, t.TempDir())
	for name, tail := range map[string]string{
		"runs with short tags off": "<? /* ?>\n<?php system('id'); /* */\n",
		"runs with short tags on":  "<? system('id');\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeTempPHP(t, "<?php\necho 'site';\n?>\n"+tail)
			res := CleanInfectedFile(path)
			got, err := os.ReadFile(path)
			if err != nil || !res.Cleaned || string(got) != "<?php\necho 'site';\n?>\n" {
				t.Fatalf("result %+v, content %q, err %v", res, got, err)
			}
		})
	}
	for name, tail := range map[string]string{
		"unjudged with short tags off": "<? /* ?>\n<?php include $part; /* */\n",
		"unjudged with short tags on":  "<? include $part;\n",
		"in a closed block":            "<? \" ?>\n<?php system('id'); // \" ?>\n",
	} {
		t.Run(name, func(t *testing.T) {
			requireCleanRefused(t, injectedSite(tail))
		})
	}
	t.Run("xml declaration", func(t *testing.T) {
		rest := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss>\n<?php the_feed();\n"
		path := writeTempPHP(t, injectedSite(rest))
		if res := CleanInfectedFile(path); !res.Cleaned {
			t.Fatalf("expected cleaned, got %+v", res)
		}
	})
}
