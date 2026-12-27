package signatures

import (
	"regexp"

	"github.com/pidginhost/csm/internal/yara"
)

// The bank and carrier rules count phrases around a single field. Independent
// pairs can reach the minimum on different forms. Keep the same field as the
// anchor for the collector and the carrier claim, as the YARA rules do.
func (r *Rule) matchRefuted(content []byte) bool {
	switch r.Name {
	case "phishing_bank_generic", "phishing_dhl_fedex":
		pairs := r.compiledRegexPairs
		// Older rule files and custom replacements may not use a common field.
		if len(pairs) == 0 {
			return false
		}
		for _, pair := range pairs {
			if pair.second != pairs[0].second {
				return false
			}
		}
		return !r.hasCollector(content)
	default:
		return yara.MatchRefuted(r.Name, content)
	}
}

var (
	formAction      = regexp.MustCompile(`(?i)<form\b(?:[^>"']{0,300}(?:"[^"]{0,300}"|'[^']{0,300}'))*[^>"']{0,300}\s+action\s*=\s*["']\s*(?:https?://[^"'<>]{1,200}|/[^"'<>]{0,200}|\.\.?/[^"'<>]{0,200}|[A-Za-z0-9_./-]{1,80}\.(?:php|asp|aspx|cgi|pl|jsp|do)(?:[/?#][^"'<>]{0,100})?)["']`)
	carrierClaim    = regexp.MustCompile(`(?i)<(?:title|h[12])\b[^<>]{0,200}>\s*(?:(?:welcome to|sign in to|log ?in to|my|your|track your|tracking)\s+)?(?:(?:dhl|fedex|ups)\b|delivery notification)|<title\b[^<>]{0,200}>[^<>]{0,100}[|:-]\s*(?:dhl|fedex|ups)(?:\s+\w{1,20})?\s*</title|<link\b[^>]{0,300}\bhref\s*=\s*["']?https?://(?:[\w-]{1,40}\.){0,3}(?:dhl|fedex|ups)\.com/`)
	carrierLure     = regexp.MustCompile(`(?i)\b(?:tracking number|parcel|package|shipment|delivery)\b[^<>]{0,60}\b(?:on hold|held at|suspended|is pending|undeliverable|(?:could not|couldn.t|cannot|can.t) be delivered)\b|\b(?:unable|failed|tried) to deliver\b|\bredelivery fee\b`)
	carrierRequest  = regexp.MustCompile(`(?i)(?:(?:\bfetch\s*\(|\bsendBeacon\s*\(|\.post\s*\(|\.open\s*\(\s*["'` + "`" + `](?:post|get)["'` + "`" + `]\s*,|\.ajax\s*\(\s*\{[^}]{0,300}\burl\s*:|\baxios\s*\()\s*["'` + "`" + `](?:https?:)?//|api\.telegram\.org/bot)`)
	carrierPassword = regexp.MustCompile(`(?i)(?:^|[^\[\w-])type\s*=\s*["']?password\b`)
	carrierBot      = regexp.MustCompile(`(?i)api\.telegram\.org/bot`)
)

// Offsets are visited in field order. Discarding earlier matches bounds the
// work even when a page repeats a form or a phrase many times.
type pageOffsets [][]int

func (m *pageOffsets) within(lo, hi int) bool {
	for len(*m) > 0 && (*m)[0][0] < lo {
		*m = (*m)[1:]
	}
	return len(*m) > 0 && (*m)[0][0] <= hi
}

func (r *Rule) hasCollector(content []byte) bool {
	pairs := r.compiledRegexPairs
	phrases := make([]pageOffsets, len(pairs))
	for i, pair := range pairs {
		phrases[i] = pair.first.FindAllIndex(content, -1)
	}
	forms := pageOffsets(formAction.FindAllIndex(content, -1))
	var requests, passwords, lures, bots pageOffsets
	carrier := r.Name == "phishing_dhl_fedex"
	claim := carrier && carrierClaim.Match(content)
	if carrier {
		requests = carrierRequest.FindAllIndex(content, -1)
		passwords = carrierPassword.FindAllIndex(content, -1)
		lures = carrierLure.FindAllIndex(content, -1)
		bots = carrierBot.FindAllIndex(content, -1)
	}
	for _, field := range pairs[0].second.FindAllIndex(content, -1) {
		pos := field[0]
		count := 0
		for i, pair := range pairs {
			if phrases[i].within(pos-pair.maxDistance, pos+pair.maxDistance) {
				count++
			}
		}
		if count < r.MinMatch {
			continue
		}
		if !carrier {
			if forms.within(pos-1499, pos) {
				return true
			}
			continue
		}
		request := requests.within(pos-1200, pos+1200)
		if (request || forms.within(pos-1500, pos)) &&
			(claim || lures.within(pos-1500, pos) || bots.within(pos-1200, pos+1200) || request && passwords.within(pos, pos)) {
			return true
		}
	}
	return false
}
