package remotedata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// AbuseIPDBReply is what CSM uses of an AbuseIPDB check. Error is set when the
// API reported one, and the rest is then empty.
type AbuseIPDBReply struct {
	Score        int    `json:"score"`
	UsageType    string `json:"usage_type,omitempty"`
	ISP          string `json:"isp,omitempty"`
	TotalReports int    `json:"total_reports,omitempty"`
	Error        string `json:"error,omitempty"`
}

// UpstreamReply is a panel's answer about one address. The caller checks that
// it is the address it asked about.
type UpstreamReply struct {
	IP     string `json:"ip"`
	Score  int    `json:"score"`
	TTLSec int64  `json:"ttl_sec,omitempty"`
}

// RDAPReply names the holder of an address.
type RDAPReply struct {
	Name    string `json:"name,omitempty"`
	Country string `json:"country,omitempty"`
	Org     string `json:"org,omitempty"`
}

type rspamdReply struct {
	Score int `json:"score"`
}

// AbuseIPDB reads the reply to an AbuseIPDB check.
func AbuseIPDB(ctx context.Context, body io.Reader) (AbuseIPDBReply, error) {
	return readValue(ctx, Request{Kind: KindAbuseIPDB}, body, func(r AbuseIPDBReply) error {
		if err := checkScore(r.Score); err != nil {
			return err
		}
		if r.TotalReports < 0 || r.Error != "" && r != (AbuseIPDBReply{Error: r.Error}) {
			return errors.New("invalid AbuseIPDB result")
		}
		return checkTexts(r.UsageType, r.ISP, r.Error)
	})
}

// Upstream reads the reply of a shared reputation cache. A score out of range
// is the source's mistake, which the caller reports.
func Upstream(ctx context.Context, body io.Reader) (UpstreamReply, error) {
	return readValue(ctx, Request{Kind: KindUpstream}, body, func(r UpstreamReply) error { return checkIP(r.IP) })
}

// RspamdScore reads an rspamd history and returns the 0..100 score of ip.
func RspamdScore(ctx context.Context, ip string, body io.Reader) (int, error) {
	r, err := readValue(ctx, Request{Kind: KindRspamd, IP: ip}, body, func(r rspamdReply) error { return checkScore(r.Score) })
	return r.Score, err
}

// RDAP reads a registry's record of an address.
func RDAP(ctx context.Context, body io.Reader) (RDAPReply, error) {
	return readValue(ctx, Request{Kind: KindRDAP}, body, func(r RDAPReply) error { return checkTexts(r.Name, r.Country, r.Org) })
}

func readValue[T any](ctx context.Context, req Request, body io.Reader, check func(T) error) (T, error) {
	var got, none T
	err := read(ctx, req, body, func(reply []byte) error {
		got = none
		if err := decodeReply(reply, &got); err != nil {
			return err
		}
		return check(got)
	})
	if err != nil {
		return none, err
	}
	return got, nil
}

func checkScore(score int) error {
	if score < 0 || score > 100 {
		return fmt.Errorf("score %d out of range", score)
	}
	return nil
}

func parseAbuseIPDB(_ Request, body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var api struct {
		Data struct {
			AbuseConfidenceScore *int   `json:"abuseConfidenceScore"`
			UsageType            string `json:"usageType"`
			ISP                  string `json:"isp"`
			TotalReports         int    `json:"totalReports"`
		} `json:"data"`
		Errors []struct {
			Detail string `json:"detail"`
			Status int    `json:"status"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(data, &api); err != nil {
		return nil, err
	}
	if len(api.Errors) > 0 {
		detail := CleanText(api.Errors[0].Detail)
		if detail == "" {
			detail = "no detail given"
		}
		return json.Marshal(AbuseIPDBReply{Error: detail})
	}
	if api.Data.AbuseConfidenceScore == nil {
		return nil, errors.New("missing AbuseIPDB score")
	}
	if err := checkScore(*api.Data.AbuseConfidenceScore); err != nil {
		return nil, err
	}
	if api.Data.TotalReports < 0 {
		return nil, errors.New("negative AbuseIPDB report count")
	}
	return json.Marshal(AbuseIPDBReply{
		Score:        *api.Data.AbuseConfidenceScore,
		UsageType:    CleanText(api.Data.UsageType),
		ISP:          CleanText(api.Data.ISP),
		TotalReports: api.Data.TotalReports,
	})
}

func checkIP(ip string) error {
	if net.ParseIP(ip) == nil {
		return errors.New("invalid upstream IP")
	}
	return nil
}

func parseUpstream(_ Request, body io.Reader) ([]byte, error) {
	// The first value counts, whatever a panel prints after it.
	var api struct {
		IP     string `json:"ip"`
		Score  *int   `json:"score"`
		Source string `json:"source"`
		TTLSec int64  `json:"ttl_sec"`
	}
	if err := json.NewDecoder(body).Decode(&api); err != nil {
		return nil, err
	}
	if err := checkIP(api.IP); err != nil {
		return nil, err
	}
	if api.Score == nil {
		return nil, errors.New("missing upstream score")
	}
	return json.Marshal(UpstreamReply{IP: api.IP, Score: *api.Score, TTLSec: api.TTLSec})
}

func parseRspamd(req Request, body io.Reader) ([]byte, error) {
	rows, err := decodeRspamdHistory(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(rspamdReply{Score: scoreRspamdHistory(rows, req.IP, time.Now())})
}

func parseRDAP(_ Request, body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var api struct {
		Name     string `json:"name"`
		Country  string `json:"country"`
		Handle   string `json:"handle"`
		Entities []struct {
			VCardArray []any    `json:"vcardArray"`
			Roles      []string `json:"roles"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(data, &api); err != nil {
		return nil, err
	}
	reply := RDAPReply{Name: CleanText(api.Name), Country: CleanText(api.Country)}
	for _, entity := range api.Entities {
		for _, role := range entity.Roles {
			if role != "registrant" && role != "abuse" || len(entity.VCardArray) < 2 {
				continue
			}
			props, _ := entity.VCardArray[1].([]any)
			for _, prop := range props {
				field, _ := prop.([]any)
				if len(field) < 4 || field[0] != "fn" {
					continue
				}
				if org, ok := field[3].(string); ok {
					reply.Org = CleanText(org)
				}
			}
		}
	}
	return json.Marshal(reply)
}

// NormalizeIP is ip in canonical form, or trimmed when it is not an address.
func NormalizeIP(ip string) string {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	return parsed.String()
}
