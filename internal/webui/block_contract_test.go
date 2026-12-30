package webui

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/blockop/blockoptest"
	"github.com/pidginhost/csm/internal/firewall"
)

func TestWebUIOperatorBlockContract(t *testing.T) {
	blockoptest.Run(t, func(t *testing.T, fw blockop.Firewall) blockoptest.Caller {
		s := newTestServerWithFirewall(t, "tok")
		s.blocker = fw
		send := func(handler http.HandlerFunc, body map[string]string) (string, error) {
			raw, err := json.Marshal(body)
			if err != nil {
				return "", err
			}
			w := httptest.NewRecorder()
			handler(w, jsonPost("/", string(raw)))
			var reply struct{ Error, Warning string }
			if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
				return "", err
			}
			if w.Code != http.StatusOK {
				return "", errors.New(reply.Error)
			}
			return reply.Warning, nil
		}
		return blockoptest.Caller{
			Source: firewall.SourceWebUI,
			Block: func(ip string, ttl time.Duration) (string, error) {
				return send(s.apiBlockIP, map[string]string{"ip": ip, "duration": ttl.String()})
			},
			Unblock: func(ip string) (string, error) {
				return send(s.apiUnblockIP, map[string]string{"ip": ip})
			},
		}
	})
}
