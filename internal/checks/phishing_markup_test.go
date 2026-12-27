package checks

import (
	"strings"
	"testing"
)

func TestIframePhishingUsesActiveFrameAttributes(t *testing.T) {
	const frame = `<iframe src=//video.example/embed width="100%"></iframe>`
	for _, markup := range []string{
		"<!--" + frame + "-->",
		"<template>" + frame + "</template>",
		`<style>img {width:100%} .hero {position:fixed}</style><iframe src="//video.example/embed" width="100"></iframe>`,
		`<iframe src="//video.example/embed" style="max-width:100%"></iframe>`,
		"<script>const text = '" + frame + "';</script>",
		`<iframe src="/local" style="width:100%"></iframe><iframe src="//video.example/embed" width="100"></iframe>`,
	} {
		path := writeHTML(t, markup)
		if got := checkIframePhishing(t.Context(), path); got != "" {
			t.Errorf("inert or small frame %q reported as %q", markup, got)
		}
	}
	for _, selector := range []string{"iframe", "IFRAME", "IFrame.hero", ".hero", "#container", "html, body, iframe"} {
		markup := "<style>" + selector + ` {width:100%}</style><iframe src="//video.example/embed" class="hero" id="container"></iframe>`
		if got := iframePhishing([]byte(markup)); !strings.Contains(got, "video.example/embed") {
			t.Errorf("missed full-screen frame with selector %q", selector)
		}
	}
	path := writeHTML(t, `<iframe src="&#72;TTPS://evil.example/login" width="100%"></iframe>`)
	if got := checkIframePhishing(t.Context(), path); !strings.Contains(got, "evil.example/login") {
		t.Errorf("missed full-screen frame: %q", got)
	}
}
