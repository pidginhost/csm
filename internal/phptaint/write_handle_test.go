package phptaint

import (
	"context"
	"slices"
	"testing"
)

func TestHandleWriteThenInclude(t *testing.T) {
	for name, src := range map[string]string{
		"fwrite":        `$h = fopen($p, 'w'); fwrite($h, curl_exec($c)); fclose($h); include $p;`,
		"fputs":         `$h = fopen($p, 'w'); fputs($h, curl_exec($c)); fclose($h); include $p;`,
		"condition":     `if (($h = @fopen('/tmp/x.php', "wb")) !== false) { fwrite($h, curl_exec($c), 100); } include "/tmp/x.php";`,
		"or die":        `$h = fopen($p, 'w') or die(); fwrite($h, curl_exec($c)); include $p;`,
		"unknown mode":  `$h = fopen($p, $m); fwrite($h, curl_exec($c)); include $p;`,
		"read and set":  `$h = fopen($p, 'r+'); fwrite($h, curl_exec($c)); include $p;`,
		"inline":        `fwrite(fopen($p, 'w'), curl_exec($c)); include $p;`,
		"named":         `$h = fopen(mode: 'w', filename: $p); fwrite(data: curl_exec($c), stream: $h); include $p;`,
		"import":        `use function fopen as o; use function fwrite as w; $h = o($p, 'w'); w($h, curl_exec($c)); include $p;`,
		"second handle": `$h = fopen($log, 'a'); fwrite($h, 'x'); $h = fopen($p, 'w'); fwrite($h, curl_exec($c)); include $p;`,
		"in function":   `function f($c, $p) { $h = fopen($p, 'w'); fwrite($h, curl_exec($c)); include $p; }`,
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzedFlow(t, "<?php "+src)
			if got.Source != "curl_exec" || got.Sink != "include" || got.Confidence != ConfidenceHigh || got.Basis != BasisAlwaysRemote {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestHandleWriteFollowsCallers(t *testing.T) {
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"fwrite": `function save($u, $p) { $h = fopen($p, 'w'); fwrite($h, file_get_contents($u)); include $p; } @save('URL', 'a.php');`,
	})
}

func TestHandleWriteElsewhere(t *testing.T) {
	for name, src := range map[string]string{
		"other file":       `$h = fopen('/tmp/x.json', 'w'); fwrite($h, curl_exec($c)); include 'a.php';`,
		"clean content":    `$x = curl_exec($c); $h = fopen('/tmp/x.php', 'w'); fwrite($h, 'a'); include '/tmp/x.php';`,
		"opened to read":   `$h = fopen('/tmp/in.php', 'rb'); $h = fopen('/tmp/x.json', 'w'); fwrite($h, curl_exec($c)); include '/tmp/in.php';`,
		"other handle":     `$g = fopen('/tmp/a.php', 'w'); $h = fopen('/tmp/x.json', 'w'); fwrite($h, curl_exec($c)); include '/tmp/a.php';`,
		"length is remote": `$h = fopen('/tmp/x.php', 'w'); fwrite($h, 'a', curl_exec($c)); include '/tmp/x.php';`,
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(context.Background(), []byte("<?php "+src))
			if got.Status != StatusAnalyzed || len(got.Results) != 0 || len(got.PrecisionLoss) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestUnknownHandleIsRecorded(t *testing.T) {
	for src, want := range map[string]bool{
		`fwrite($h, curl_exec($c)); include 'a.php';`:                               true,
		`fwrite($this->h, curl_exec($c)); include 'a.php';`:                         true,
		`$h = open('a'); fwrite($h, curl_exec($c)); include 'a.php';`:               true,
		`$h = fopen($o->p, 'w'); fwrite($h, curl_exec($c)); include 'a.php';`:       true,
		`fwrite($h, 'a'); $x = curl_exec($c); include 'a.php';`:                     false,
		`fwrite($h, curl_exec($c)); eval('1;');`:                                    false,
		`$h = fopen('b.json', 'w'); fwrite($h, curl_exec($c)); include 'a.php';`:    false,
		`$h = fopen('b.json', 'r'); fwrite($h, curl_exec($c)); include 'b.json';`:   true,
		`fwrite($h, curl_exec($c)); fwrite($h, curl_exec($c)); require_once 'a.p';`: true,
	} {
		got := Analyze(context.Background(), []byte("<?php "+src))
		if got.Status != StatusAnalyzed || len(got.Results) != 0 || slices.Contains(got.PrecisionLoss, testWriteLoss) != want {
			t.Errorf("%s: got %+v, want loss %t", src, got, want)
		}
	}
}
