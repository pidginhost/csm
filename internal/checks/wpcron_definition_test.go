package checks

import (
	"os"
	"strings"
	"testing"
)

func TestWPCronOnlyRemovesActiveManagedLine(t *testing.T) {
	const prefix = "<?php\ndefine('DISABLE_WP_CRON', false);\n"
	const rest = "$help = <<<HELP\n" + wpCronDefineLine + "\nHELP;\n/*\n" + wpCronDefineLine + "\n*/\n?>\n" + wpCronDefineLine + "\n"
	got, err := disableWPCronIn([]byte(prefix + wpCronDefineLine + "\r\n" + rest))
	if err != nil || string(got) != strings.Replace(prefix, "false", "true", 1)+rest {
		t.Fatalf("changed literal text: %q, err %v", got, err)
	}
}

func TestWPCronRefusesUncertainFixBeforeCron(t *testing.T) {
	for name, code := range map[string]string{
		"conditional true":         "if ($dev) define('DISABLE_WP_CRON', true);",
		"unrelated guard":          "defined('disable_wp_cron') || define('DISABLE_WP_CRON', false);",
		"computed before true":     "define('DISABLE_WP_CRON', getenv('FLAG'));\n" + wpCronDefineLine,
		"class constant":           "class Flags { const DISABLE_WP_CRON = true; }",
		"conditional managed line": "define('DISABLE_WP_CRON', false);\nif ($dev)\n" + wpCronDefineLine,
		"grouped constant":         "const DEBUG = false, DISABLE_WP_CRON = false;",
		"named arguments":          "define(constant_name: 'DISABLE_WP_CRON', value: false);",
	} {
		t.Run(name, func(t *testing.T) {
			src := strings.Replace(sampleWPConfig, "$table_prefix", code+"\n$table_prefix", 1)
			path, _ := wpCronTestEnv(t, src)
			rec := &crontabRecorder{}
			withMockCmd(t, rec.mock())
			result := FixDisableWPCron(path, WPCronFixOptions{})
			if !result.Refused || result.Success || rec.installCalls != 0 || readFile(t, path) != src {
				t.Fatalf("expected refusal before any write, got %+v and %d installs", result, rec.installCalls)
			}
		})
	}
}

func TestWPCronClassConstantDoesNotDisableScheduling(t *testing.T) {
	for _, prefix := range []string{"", "class Other { const DISABLE_WP_CRON = false; }"} {
		if wpCronHasActiveDisableDefine([]byte("<?php " + prefix + "class Flags { const DISABLE_WP_CRON = true; }")) {
			t.Fatalf("class constant mistaken for global constant after %q", prefix)
		}
	}
}

func TestWPCronRefusesNamespacedConstant(t *testing.T) {
	src := strings.Replace(sampleWPConfig, "<?php", "<?php namespace Shop; const DISABLE_WP_CRON = false;", 1)
	path, _ := wpCronTestEnv(t, src)
	rec := &crontabRecorder{}
	withMockCmd(t, rec.mock())
	result := FixDisableWPCron(path, WPCronFixOptions{})
	if !result.Refused || result.Success || rec.installCalls != 0 || readFile(t, path) != src {
		t.Fatalf("expected refusal before any write, got %+v and %d installs", result, rec.installCalls)
	}
}

func TestWPCronConstantScope(t *testing.T) {
	for _, tt := range []struct {
		code     string
		disabled bool
	}{
		{"namespace Shop; const DISABLE_WP_CRON = true;", false},
		{"namespace Shop { const DISABLE_WP_CRON = true; }", false},
		{"namespace Shop { } namespace /* global */ { const DISABLE_WP_CRON = true; }", true},
		{"namespace { class Flags { const DISABLE_WP_CRON = true; } }", false},
		{"namespace Shop; define('DISABLE_WP_CRON', true);", true},
		{"class Flags { const DISABLE_WP_CRON = true; } define('DISABLE_WP_CRON', false); define('DISABLE_WP_CRON', true);", false},
		{"namespace Shop; const DISABLE_WP_CRON = false; define('DISABLE_WP_CRON', true);", true},
		{"namespace\\setup(); const DISABLE_WP_CRON = true;", true},
	} {
		if got := wpCronHasActiveDisableDefine([]byte("<?php " + tt.code)); got != tt.disabled {
			t.Errorf("%s: disabled = %t, want %t", tt.code, got, tt.disabled)
		}
	}
}

func TestWPCronKeepsEditDuringInstall(t *testing.T) {
	src := strings.Replace(sampleWPConfig, "$table_prefix", "define('DISABLE_WP_CRON', false);\n$table_prefix", 1)
	path, _ := wpCronTestEnv(t, src)
	edited := strings.Replace(src, "'wp_'", "'wx_'", 1)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := &crontabRecorder{}
	mock := rec.mock()
	run := mock.run
	mock.run = func(name string, args ...string) ([]byte, error) {
		if err := os.WriteFile(path, []byte(edited), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
		return run(name, args...)
	}
	withMockCmd(t, mock)
	result := FixDisableWPCron(path, WPCronFixOptions{})
	if rec.installCalls != 1 || result.Success || !strings.Contains(result.Error, "system cron installed") || readFile(t, path) != edited {
		t.Fatalf("concurrent edit lost or misreported: %+v", result)
	}
}
