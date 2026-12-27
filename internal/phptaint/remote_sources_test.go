package phptaint

import (
	"context"
	"testing"
)

func TestRemoteSourceFunctions(t *testing.T) {
	for name, src := range map[string]string{
		"wp_remote_post":         `$r = wp_remote_post($u); eval($r['body']);`,
		"wp_remote_request":      `$r = wp_remote_request($u); eval($r['body']);`,
		"wp_safe_remote_get":     `$r = wp_safe_remote_get($u); eval($r['body']);`,
		"wp_safe_remote_post":    `$r = wp_safe_remote_post($u); eval($r['body']);`,
		"wp_safe_remote_request": `$r = wp_safe_remote_request($u); eval($r['body']);`,
		"pfsockopen":             `$h = pfsockopen('192.0.2.1', 80); eval(fgets($h));`,
		"stream_socket_client":   `$h = stream_socket_client($a); eval(stream_get_contents($h));`,
		"upper case":             `$r = WP_Remote_Post($u); eval($r['body']);`,
		"imported":               `use function wp_remote_post as p; $r = p($u); eval($r['body']);`,
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzedFlow(t, "<?php "+src)
			if got.Sink != "eval" || got.Confidence != ConfidenceHigh || got.Basis != BasisAlwaysRemote {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestSocketOpenedAloneIsCandidate(t *testing.T) {
	if got := analyzedFlow(t, `<?php eval(stream_socket_client($a));`); got.Source != "stream_socket_client" {
		t.Errorf("got %+v", got)
	}
}

func TestResponseWithoutBodyIsNotASource(t *testing.T) {
	for _, src := range []string{
		`$r = wp_remote_head($u); eval($r['x']); curl_exec($c);`,
		`$x = wp_remote_retrieve_response_code($r); include 'v' . $x; curl_exec($c);`,
	} {
		if got := Analyze(context.Background(), []byte("<?php "+src)); got.Status != StatusAnalyzed || len(got.Results) != 0 {
			t.Errorf("%s: got %+v", src, got)
		}
	}
}

func TestPrintedResponseReadFromBuffer(t *testing.T) {
	for name, src := range map[string]string{
		"get clean":    `ob_start(); curl_exec($c); $x = ob_get_clean(); eval($x);`,
		"get contents": `ob_start(); curl_exec($c); $x = ob_get_contents(); ob_end_clean(); eval($x);`,
		"get flush":    `ob_start(); curl_exec($c); eval(ob_get_flush());`,
		"quiet":        `ob_start(); @curl_exec($c); eval(ob_get_clean());`,
		"grouped":      `ob_start(); (curl_exec($c)); eval(ob_get_clean());`,
		"in a branch":  `ob_start(); if ($c) { curl_exec($c); } eval(ob_get_clean());`,
		"imported":     `use function curl_exec as e, ob_get_clean as o; ob_start(); e($c); eval(o());`,
		"in function":  `function g($c) { ob_start(); curl_exec($c); return ob_get_clean(); } eval(g($c));`,
		"in method":    `class A { function r($c) { ob_start(); curl_exec($c); $x = ob_get_clean(); eval($x); } }`,
		"local fetch":  `ob_start(); curl_exec($c); eval(ob_get_clean() . file_get_contents($p));`,
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzedFlow(t, "<?php "+src)
			if got.Sink != "eval" || got.Confidence != ConfidenceHigh || got.Basis != BasisAlwaysRemote {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestBufferWithoutPrintedResponse(t *testing.T) {
	for name, src := range map[string]string{
		"response kept":    `ob_start(); $r = curl_exec($c); $x = ob_get_clean(); eval($x);`,
		"response passed":  `ob_start(); f(curl_exec($c)); $x = ob_get_clean(); eval($x);`,
		"read before":      `ob_start(); $x = ob_get_clean(); curl_exec($c); eval($x);`,
		"other scope":      `function g($c) { curl_exec($c); } ob_start(); $x = ob_get_clean(); eval($x);`,
		"nested scope":     `ob_start(); $f = function ($c) { curl_exec($c); }; $x = ob_get_clean(); eval($x);`,
		"buffer discarded": `ob_start(); curl_exec($c); ob_end_clean(); eval('1;');`,
		"readfile count":   `ob_start(); $n = readfile('https://example.com/a'); ob_end_clean(); include 'v' . $n;`,
		"readfile local":   `ob_start(); readfile(__DIR__ . '/a.txt'); eval(ob_get_clean());`,
		"readfile after":   `ob_start(); $x = ob_get_clean(); readfile('https://example.com/a'); eval($x);`,
		"length":           `ob_start(); curl_exec($c); include 'v' . ob_get_length();`,
		"method":           `ob_start(); $o->curl_exec($c); $x = ob_get_clean(); eval($x); fopen('a', 'r');`,
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(context.Background(), []byte("<?php "+src))
			if got.Status != StatusAnalyzed || len(got.Results) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestPrintedFileReadFromBuffer(t *testing.T) {
	for name, tc := range map[string]struct {
		src   string
		conf  Confidence
		basis Basis
	}{
		"remote":         {`ob_start(); readfile('https://example.com/a'); eval(ob_get_clean());`, ConfidenceHigh, BasisLiteral},
		"count kept":     {`ob_start(); $n = readfile(filename: 'https://example.com/a'); eval(ob_get_clean());`, ConfidenceHigh, BasisLiteral},
		"remote last":    {`ob_start(); readfile($p); readfile('https://example.com/a'); eval(ob_get_clean());`, ConfidenceHigh, BasisLiteral},
		"remote first":   {`ob_start(); readfile('https://example.com/a'); readfile($p); eval(ob_get_clean());`, ConfidenceHigh, BasisLiteral},
		"unknown":        {`ob_start(); readfile($p); eval(ob_get_clean());`, ConfidenceLow, BasisUnresolved},
		"passed on":      {`function run($x) { eval($x); } ob_start(); readfile('https://example.com/a'); run(ob_get_clean());`, ConfidenceHigh, BasisLiteral},
		"among requests": {`ob_start(); readfile($p); curl_exec($c); eval(ob_get_clean());`, ConfidenceHigh, BasisAlwaysRemote},
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzedFlow(t, "<?php "+tc.src)
			if got.Sink != "eval" || got.Confidence != tc.conf || got.Basis != tc.basis {
				t.Errorf("got %+v", got)
			}
		})
	}
}
