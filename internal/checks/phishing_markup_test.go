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

// A browser applies nested rules, closes open blocks at the end of the sheet
// and lets a fixed wrapper carry the frame.
func TestIframePhishingFollowsStylesheetStructure(t *testing.T) {
	const frame = `<iframe src="//evil.example/login" class="hero"></iframe>`
	const tall = `<iframe src="//evil.example/login" style="height:100vh"></iframe>`
	for name, page := range map[string]string{
		"media query":        `<style>@media screen{p{margin:0}iframe{width:100%}}</style>` + frame,
		"nested conditions":  `<style>@layer a{@supports (display:grid){.hero{position:fixed}}}</style>` + frame,
		"nested rule":        `<style>body{margin:0;iframe{width:100%}}</style>` + frame,
		"before nested rule": `<style>.hero{position:fixed;p{margin:0}}</style>` + frame,
		"unclosed rule":      `<style>iframe{width:100%</style>` + frame,
		"after import":       `<style>@import "a.css";iframe{width:100%}</style>` + frame,
		"brace in string":    `<style>p:after{content:"}{"}iframe{width:100%}</style>` + frame,
		"comment in string":  `<style>p:after{content:"/*"}iframe{width:100%}</style>` + frame,
		"comment in address": `<style>p{background:url(/*)}iframe{width:100%}</style>` + frame,
		"escaped address":    `<style>p{background:url(\)/*)}iframe{width:100%}</style>` + frame,
		"other function":     `<style>p{color:xurl(/*)*/)}iframe{width:100%}</style>` + frame,
		"image style sheet":  `<svg><style>iframe{<!-- -->width:100%}</style></svg>` + frame,
		"split selector":     `<svg><style><!-- -->iframe{width:100%}</style></svg>` + frame,
		"selector list":      `<style>:is(p > a, iframe){width:100%}</style>` + frame,
		"attribute selector": `<style>[class="hero"]{width:100%}</style>` + frame,
		"non-ASCII class":    "<style>.her\u00f3{width:100%}</style><iframe src='//evil.example/login' class='her\u00f3'></iframe>",
		"first class":        `<style>.hero{width:100%}</style><iframe src="//evil.example/login" class="hero" class="other"></iframe>`,
		"selector case":      `<style>.HERO{width:100%}</style>` + frame,
		"fixed wrapper":      `<style>#w{position:fixed}</style><div id="w">` + frame + `</div>`,
		"wrapper style":      `<div style="top:0;position:fixed">` + frame + `</div>`,
		"viewport units":     tall,
		"minimum width":      `<style>iframe{min-width:100%}</style>` + frame,
	} {
		if got := iframePhishing([]byte(page)); !strings.Contains(got, "evil.example/login") {
			t.Errorf("%s: missed the full-screen frame", name)
		}
	}
	const small = `<iframe src="//video.example/embed" width="560"></iframe>`
	for name, page := range map[string]string{
		"commented rule":     `<style>/* iframe{width:100%} */</style>` + small,
		"other element":      `<style>@media screen{img{width:100%}.menu{position:fixed}}</style>` + small,
		"text in string":     `<style>p:after{content:"iframe{width:100%}"}</style>` + small,
		"full-width page":    `<style>html,body{width:100%;height:100%}</style>` + small,
		"image animation":    `<style>@keyframes grow{100%{width:100%}}img{animation:grow 2s}</style>` + small,
		"nested condition":   `<style>.menu{@media screen{width:100%}}</style><div class="menu"></div>` + small,
		"quoted declaration": `<style>iframe{--example:"x;width:100%"}</style>` + small,
		"duplicate width":    `<iframe src="//video.example/embed" width="560" width="100%"></iframe>`,
		"fixed neighbour":    `<style>#menu{position:fixed}</style><div id="menu"></div>` + small,
	} {
		if got := iframePhishing([]byte(page)); got != "" {
			t.Errorf("%s: small frame reported as %q", name, got)
		}
	}
}
