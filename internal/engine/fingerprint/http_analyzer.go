package fingerprint

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// HTTPInfo holds the result of an HTTP service analysis.
type HTTPInfo struct {
	// StatusCode is the HTTP response status code (e.g. 200, 404).
	StatusCode int

	// Title is the page title extracted from the <title> element.
	Title string

	// Server is the value of the Server response header.
	Server string

	// TechStack is a list of detected technologies (Wappalyzer-style detection).
	TechStack []string

	// FaviconHash is the mmh3 hash of the favicon.ico, if available.
	FaviconHash string

	// HasRobotsTXT indicates whether /robots.txt exists and is accessible.
	HasRobotsTXT bool

	// HasSitemapXML indicates whether /sitemap.xml exists and is accessible.
	HasSitemapXML bool

	// Headers contains all response headers for advanced analysis.
	Headers map[string][]string
}

// titleRegex extracts the content of the HTML <title> element.
var titleRegex = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// techHeaderPatterns maps HTTP header names to technology names they suggest.
// This follows the Wappalyzer approach of header-based detection.
var techHeaderPatterns = []struct {
	header string
	pattern string
	tech   string
}{
	{"Server", `(?i)Apache`, "Apache HTTP Server"},
	{"Server", `(?i)nginx`, "Nginx"},
	{"Server", `(?i)Microsoft-IIS`, "Microsoft IIS"},
	{"Server", `(?i)lighttpd`, "lighttpd"},
	{"Server", `(?i)Caddy`, "Caddy"},
	{"Server", `(?i)Tomcat`, "Apache Tomcat"},
	{"Server", `(?i)Jetty`, "Eclipse Jetty"},
	{"Server", `(?i)Gunicorn`, "Gunicorn"},
	{"Server", `(?i)Python`, "Python WSGI"},
	{"Server", `(?i)Express`, "Express.js"},
	{"Server", `(?i)Werkzeug`, "Python Werkzeug"},
	{"Server", `(?i)CherryPy`, "CherryPy"},
	{"Server", `(?i)WSGIServer`, "Python WSGI"},
	{"X-Powered-By", `(?i)PHP`, "PHP"},
	{"X-Powered-By", `(?i)ASP\.NET`, "ASP.NET"},
	{"X-Powered-By", `(?i)Express`, "Express.js"},
	{"X-Powered-By", `(?i)Next\.js`, "Next.js"},
	{"X-Powered-By", `(?i)Nuxt`, "Nuxt.js"},
	{"X-AspNet-Version", `.*`, "ASP.NET"},
	{"X-AspNetMvc-Version", `.*`, "ASP.NET MVC"},
	{"X-Drupal-Cache", `.*`, "Drupal"},
	{"X-Drupal-Dynamic-Cache", `.*`, "Drupal"},
	{"X-Generator", `(?i)Drupal`, "Drupal"},
	{"X-Generator", `(?i)WordPress`, "WordPress"},
	{"X-Generator", `(?i)Joomla`, "Joomla"},
	{"X-Generator", `(?i)MediaWiki`, "MediaWiki"},
	{"X-Generator", `(?i)TYPO3`, "TYPO3"},
	{"X-Generator", `(?i)Hugo`, "Hugo"},
	{"X-Generator", `(?i)Gatsby`, "Gatsby"},
	{"Set-Cookie", `(?i)PHPSESSID`, "PHP"},
	{"Set-Cookie", `(?i)JSESSIONID`, "Java"},
	{"Set-Cookie", `(?i)ASP\.NET_SessionId`, "ASP.NET"},
	{"Set-Cookie", `(?i)laravel_session`, "Laravel"},
	{"Set-Cookie", `(?i)django`, "Django"},
	{"Set-Cookie", `(?i)rack\.session`, "Ruby on Rails"},
	{"Set-Cookie", `(?i)connect\.sid`, "Express.js"},
	{"X-Runtime", `.*`, "Ruby on Rails"},
	{"X-Request-Id", `.*`, "Heroku/Rails"},
	{"X-Django-Version", `.*`, "Django"},
	{"CF-RAY", `.*`, "Cloudflare"},
	{"CF-Cache-Status", `.*`, "Cloudflare"},
	{"X-Cache", `(?i)HIT|MISS`, "Varnish"},
	{"X-Cache", `(?i)MISS from cloudfront`, "Amazon CloudFront"},
	{"Via", `(?i)varnish`, "Varnish"},
	{"Via", `(?i)cloudfront`, "Amazon CloudFront"},
	{"X-Amz-Cf-Id", `.*`, "Amazon CloudFront"},
	{"X-Amz-Cf-Pop", `.*`, "Amazon CloudFront"},
	{"X-Sucuri-ID", `.*`, "Sucuri"},
	{"X-Varnish", `.*`, "Varnish"},
	{"X-Fastly-Request-ID", `.*`, "Fastly"},
	{"X-Content-Type-Options", `nosniff`, "Security Headers"},
	{"X-Frame-Options", `.*`, "Security Headers"},
	{"X-XSS-Protection", `.*`, "Security Headers"},
	{"Strict-Transport-Security", `.*`, "HSTS"},
	{"Content-Security-Policy", `.*`, "CSP"},
	{"Link", `(?i)wordpress`, "WordPress"},
	{"Link", `(?i)shortlink`, "WordPress"},
}

// bodyTechPatterns maps response body patterns to technology names.
var bodyTechPatterns = []struct {
	pattern string
	tech    string
}{
	{`(?i)wp-content/`, "WordPress"},
	{`(?i)wp-includes/`, "WordPress"},
	{`(?i)xmlrpc\.php`, "WordPress"},
	{`(?i)jquery[.-]?\d`, "jQuery"},
	{`(?i)bootstrap[.-]?\d`, "Bootstrap"},
	{`(?i)react[.-]?\d`, "React"},
	{`(?i)vue[.-]?\d`, "Vue.js"},
	{`(?i)angular[.-]?\d`, "Angular"},
	{`(?i)font-?awesome`, "Font Awesome"},
	{`(?i)drupal\.js`, "Drupal"},
	{`(?i)swagger`, "Swagger UI"},
	{`(?i)phpMyAdmin`, "phpMyAdmin"},
	{`(?i)src="[^"]*webpack`, "Webpack"},
	{`(?i)__NEXT_DATA__`, "Next.js"},
	{`(?i)__NUXT__`, "Nuxt.js"},
	{`(?i)data-reactroot`, "React"},
	{`(?i)data-reactid`, "React"},
	{`(?i)data-v-`, "Vue.js"},
	{`(?i)ng-version`, "Angular"},
	{`(?i)ng-app`, "Angular"},
	{`(?i)ng-controller`, "Angular"},
}

// AnalyzeHTTP sends an HTTP GET request to the root path of the target and
// extracts service identification information. If isTLS is true, the connection
// uses TLS. The function collects HTTP headers, page title, tech stack
// indicators, and checks for common files like robots.txt and sitemap.xml.
//
// Returns nil if the HTTP request could not be completed.
func AnalyzeHTTP(ctx context.Context, target netip.Addr, port int, isTLS bool, timeout time.Duration) *HTTPInfo {
	scheme := "http"
	if isTLS {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s:%d/", scheme, target.String(), port)

	info := &HTTPInfo{
		Headers: make(map[string][]string),
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       timeout,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Scanner/1.0)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	info.StatusCode = resp.StatusCode

	// Collect headers.
	for key, values := range resp.Header {
		info.Headers[key] = append([]string{}, values...)
	}

	// Extract Server header.
	if svr := resp.Header.Get("Server"); svr != "" {
		info.Server = svr
	}

	// Read the body (up to a reasonable limit).
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		// Continue with what we have; body reading failure is non-fatal.
	}
	body := string(bodyBytes)

	// Extract title.
	if m := titleRegex.FindStringSubmatch(body); len(m) >= 2 {
		info.Title = strings.TrimSpace(stripTags(m[1]))
	}

	// Detect tech stack.
	info.TechStack = detectTechStack(resp.Header, body)

	// Check for robots.txt.
	info.HasRobotsTXT = checkPathExists(ctx, client, scheme, target.String(), port, "/robots.txt")

	// Check for sitemap.xml.
	info.HasSitemapXML = checkPathExists(ctx, client, scheme, target.String(), port, "/sitemap.xml")

	// Try to get favicon.ico hash.
	info.FaviconHash = fetchFaviconHash(ctx, client, scheme, target.String(), port)

	return info
}

// detectTechStack analyzes HTTP response headers and body content to identify
// web technologies in use. It returns a deduplicated list of technology names.
func detectTechStack(headers http.Header, body string) []string {
	var techs []string
	seen := make(map[string]bool)

	// Check header patterns.
	for _, hp := range techHeaderPatterns {
		vals, ok := headers[hp.header]
		if !ok {
			continue
		}
		for _, val := range vals {
			if matchPattern(hp.pattern, val) {
				if !seen[hp.tech] {
					seen[hp.tech] = true
					techs = append(techs, hp.tech)
				}
			}
		}
	}

	// Check body patterns.
	for _, bp := range bodyTechPatterns {
		if matchPattern(bp.pattern, body) {
			if !seen[bp.tech] {
				seen[bp.tech] = true
				techs = append(techs, bp.tech)
			}
		}
	}

	return techs
}

// matchPattern checks whether a regular expression pattern matches a given
// string. Returns false if the pattern is invalid.
func matchPattern(pattern, s string) bool {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(s)
}

// stripTags removes HTML tags from a string, leaving only text content.
func stripTags(s string) string {
	re := regexp.MustCompile(`<[^>]*>`)
	return re.ReplaceAllString(s, "")
}

// checkPathExists sends a HEAD request to the given path and returns true if
// the server responds with a 2xx status code.
func checkPathExists(ctx context.Context, client *http.Client, scheme, host string, port int, path string) bool {
	url := fmt.Sprintf("%s://%s:%d%s", scheme, host, port, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Scanner/1.0)")

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// fetchFaviconHash retrieves the favicon.ico from the target and computes its
// mmh3 hash. Returns an empty string if the favicon is not available.
//
// Note: This implements the MurmurHash3 (32-bit) algorithm used by Shodan and
// other tools for favicon identification. The hash is returned as a decimal
// string representation of the signed 32-bit integer result.
func fetchFaviconHash(ctx context.Context, client *http.Client, scheme, host string, port int) string {
	url := fmt.Sprintf("%s://%s:%d/favicon.ico", scheme, host, port)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Scanner/1.0)")

	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || len(body) == 0 {
		return ""
	}

	hash := mmh3Hash32(body)
	return fmt.Sprintf("%d", hash)
}

// mmh3Hash32 computes the MurmurHash3 32-bit hash of the given data,
// returning a signed int32 to match the Shodan convention.
func mmh3Hash32(data []byte) int32 {
	const (
		c1 uint32 = 0xcc9e2d51
		c2 uint32 = 0x1b873593
		r1        = 15
		r2        = 13
		m  uint32 = 5
		n  uint32 = 0xe6546b64
	)

	var h1 uint32 = 0
	nblocks := len(data) / 4

	for i := 0; i < nblocks; i++ {
		k1 := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24

		k1 *= c1
		k1 = (k1 << r1) | (k1 >> (32 - r1))
		k1 *= c2

		h1 ^= k1
		h1 = (h1 << r2) | (h1 >> (32 - r2))
		h1 = h1*m + n
	}

	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) & 3 {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << r1) | (k1 >> (32 - r1))
		k1 *= c2
		h1 ^= k1
	}

	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16

	return int32(h1)
}
