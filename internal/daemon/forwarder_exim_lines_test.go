package daemon

import "testing"

func TestValiasWatcherReportsContinuedPipe(t *testing.T) {
	for name, content := range map[string]string{
		"continuation": "bob@example.com:\n \"|/home/u/x.sh\"\n",
		"no colon":     "bob@example.com \"|/home/u/x.sh\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			got := valiasFindings([]byte(content), "/etc/valiases/example.com", "example.com", map[string]bool{"example.com": true}, nil, true)
			if len(got) != 1 || got[0].Check != "email_pipe_forwarder" {
				t.Fatalf("findings = %+v", got)
			}
		})
	}
}
