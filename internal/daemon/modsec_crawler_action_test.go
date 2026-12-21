package daemon

import (
	"regexp"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

const crawlerActionMsg = "CSM: Crawler on a shop cart or wishlist action link"

// crawlerActionRule compiles both @rx operands of the 9900137 chain with Go
// regexp, which also proves they stay RE2-compatible.
func crawlerActionRule(t *testing.T) (agentRE, queryRE *regexp.Regexp) {
	t.Helper()
	chain := commentPayloadChainByID(t, 9900137)
	if n := strings.Count(string(embeddedModSec), "id:9900137,"); n != 1 {
		t.Fatalf("rule 9900137 defined %d times, want 1", n)
	}
	// The parser joins a rule's continuation lines with spaces.
	shape := regexp.MustCompile(`^SecRule REQUEST_HEADERS:User-Agent "@rx ([^"]+)" +` +
		`"id:9900137,phase:1,deny,status:403,log,t:none, +` +
		`msg:'` + regexp.QuoteMeta(crawlerActionMsg) + `',chain"\n` +
		`SecRule QUERY_STRING "@rx ([^"]+)" "t:none"$`)
	m := shape.FindStringSubmatch(chain)
	if m == nil {
		t.Fatalf("9900137 must deny in phase 1 on the client name, then the raw query: %q", chain)
	}
	return regexp.MustCompile(m[1]), regexp.MustCompile(m[2])
}

// Crawlers that name themselves follow every link on a shop page, including
// the ones that change a cart or wishlist. Each such request is an uncached
// page build, and robots.txt already asks them not to.
func TestCrawlerActionRuleMatchesNamedCrawlersOnActionLinks(t *testing.T) {
	agentRE, queryRE := crawlerActionRule(t)

	crawlers := []string{
		"meta-externalagent", "GPTBot", "OAI-SearchBot", "ClaudeBot", "anthropic-ai",
		"PerplexityBot", "Bytespider", "Amazonbot", "CCBot", "PetalBot", "AhrefsBot",
		"SemrushBot", "MJ12bot", "DotBot", "DataForSeoBot", "BLEXBot", "Barkrowler",
		"ImagesiftBot", "TikTokSpider", "meta-webindexer", "SERankingBacklinksBot",
		"Mozilla/5.0 (compatible;OAI-SearchBot/1.0)",
		"Mozilla/5.0 (compatible;\tPerplexityBot)",
		"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
		"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
		"Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
		"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36",
		"META-EXTERNALAGENT/1.1",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 (compatible; meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))",
		"Mozilla/5.0 (compatible; SERankingBacklinksBot/1.0; +https://seranking.com/backlinks-crawler)",
		"CCBot/2.0 (https://commoncrawl.org/faq/)",
	}
	for _, agent := range crawlers {
		if !agentRE.MatchString(agent) {
			t.Errorf("crawler not matched: %s", agent)
		}
	}

	// Browsers, search engines, and fetchers that act for one person or check
	// an advertiser's landing page must keep working on these links.
	others := []string{
		"",
		"ChatGPTBot/1.0",
		"GPTBot-Preview/1.0",
		"ClaudeBotUser/1.0",
		"meta-webindexer-preview/1.0",
		"Preview/1.0 (+https://seranking.com/backlinks-crawler)",
		"meta-externalfetcher/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
		"Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://example.org/gptbot)",
		"Preview/1.0 (+https://ccbot.example.org/)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/490.0.0.0]",
		"Mozilla/5.0 (Linux; Android 11; CUBOT NOTE 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (X11; Linux x86_64; Storebot-Google/1.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"AdsBot-Google (+http://www.google.com/adsbot.html)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
		"Twitterbot/1.0",
		"WhatsApp/2.23.20.0",
		"WordPress/6.7; https://shop.example",
	}
	for _, agent := range others {
		if agentRE.MatchString(agent) {
			t.Errorf("client must not be matched: %q", agent)
		}
	}

	actions := []string{
		"add-to-cart=123",
		"filter_color=white&query_type_color=or&add-to-cart=4567",
		"ADD-TO-CART=1",
		"add_to_wishlist=9&_wpnonce=0123456789",
		"remove_from_wishlist=9",
		"remove_item=0123456789abcdef&_wpnonce=0123456789",
		"paged=2&undo_item=0123456789abcdef",
	}
	for _, query := range actions {
		if !queryRE.MatchString(query) {
			t.Errorf("action link not matched: %s", query)
		}
	}

	// The same words inside a value, or as part of a longer name, are not an
	// action, and neither is an ordinary listing or filter link.
	plain := []string{
		"",
		"filter_color=white&query_type_color=or",
		"orderby=price&paged=2",
		"s=add-to-cart=1",
		"quick-add-to-cart=1",
		"add-to-cart-note=1",
		"next=%26add-to-cart%3D1",
	}
	for _, query := range plain {
		if queryRE.MatchString(query) {
			t.Errorf("query must not be matched: %q", query)
		}
	}
}

func TestCrawlerActionEscalationToggle(t *testing.T) {
	for server, line := range map[string]string{
		"apache":    modsecApacheLine("203.0.113.74", "9900137", crawlerActionMsg, ""),
		"litespeed": strings.Replace(liteSpeedTriggerLine210710, `"210710"`, `"9900137"`, 1),
	} {
		t.Run(server, func(t *testing.T) {
			resetModSecState()
			t.Cleanup(resetModSecState)
			installModSecRegistryForTest(t, map[int]string{9900137: "deny"})
			withGlobalStore(t, func(db *store.DB) {
				cfg := &config.Config{}
				cfg.Thresholds.ModSecEscalationHits = 3
				for hit := 1; hit <= 5; hit++ {
					got := parseModSecLogLineDeduped(line, cfg)
					if hit == 1 {
						if len(got) != 1 || got[0].Check != "modsec_block_realtime" {
							t.Fatalf("first denial = %+v, want one HTTP block", got)
						}
					} else if len(got) != 0 {
						t.Fatalf("excluded hit %d emitted %+v", hit, got)
					}
				}
				if err := db.RemoveModSecNoEscalateRule(9900137); err != nil {
					t.Fatal(err)
				}
				for hit := 1; hit <= 3; hit++ {
					got := parseModSecLogLineDeduped(line, cfg)
					if hit < 3 && len(got) != 0 {
						t.Fatalf("excluded history counted on hit %d: %+v", hit, got)
					}
					if hit == 3 && (len(got) != 1 || got[0].Check != "modsec_csm_block_escalation") {
						t.Fatalf("operator-enabled escalation = %+v", got)
					}
				}
			})
		})
	}
}

// A crawler's addresses also carry its link-preview fetches, and anyone can
// send a crawler's name. A deny here must never grow into a firewall block.
func TestCrawlerActionRuleNeverFeedsAFirewallBlock(t *testing.T) {
	crawlerActionRule(t)
	if modsecSingleHitRules[9900137] {
		t.Fatal("9900137 must not block on the first deny")
	}
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	excluded, err := db.GetModSecNoEscalateRules()
	if err != nil {
		t.Fatal(err)
	}
	if !excluded[9900137] {
		t.Fatal("9900137 must be excluded from escalation by default")
	}
}
