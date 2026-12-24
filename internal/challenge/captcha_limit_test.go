package challenge

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type countedReply struct {
	io.Reader
	read int64
}

func (r *countedReply) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.read += int64(n)
	return n, err
}

func (*countedReply) Close() error { return nil }

type replyTransport struct{ body io.ReadCloser }

func (t replyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: t.body, Request: r}, nil
}

func TestCaptchaReplyIsBounded(t *testing.T) {
	body := &countedReply{Reader: io.MultiReader(strings.NewReader(`{"success":true,"x":"`), strings.NewReader(strings.Repeat("a", 32<<20)), strings.NewReader(`"}`))}
	p := &captchaProvider{endpoint: "http://captcha.example/", client: &http.Client{Transport: replyTransport{body}}}
	if ok, err := p.Verify(t.Context(), "token", ""); ok || err == nil {
		t.Errorf("an oversized reply passed: %v, %v", ok, err)
	}
	if body.read > 4<<20 {
		t.Errorf("read %d bytes", body.read)
	}
}

func TestCaptchaRejectsOversizeAfterSuccess(t *testing.T) {
	body := &countedReply{Reader: strings.NewReader(`{"success":true}` + strings.Repeat(" ", maxCaptchaReplyBytes))}
	p := &captchaProvider{endpoint: "http://captcha.example/", client: &http.Client{Transport: replyTransport{body}}}
	if ok, err := p.Verify(t.Context(), "token", ""); ok || err == nil {
		t.Errorf("accepted a partial response: %v, %v", ok, err)
	}
}
