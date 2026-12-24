package publichttp

import (
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/peeridentity"
	"github.com/solodyagin/outgate/internal/registry"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/publicsuffix"
)

// BrowserConfig holds the browser origin and response policy for public tunnel traffic.
type BrowserConfig struct {
	AllowedOrigins []string                `json:"allowed_origins"`
	APIInlineTypes []string                `json:"api_inline_mime_types"`
	CookieOwners   map[string]string       `json:"cookie_owners"`
	CookiePolicies map[string]CookiePolicy `json:"cookie_policies"`
	// SSEPaths binds exact tunnel paths to service IDs with session-aware delivery.
	SSEPaths map[string]string `json:"-"`
	// WebSocketPaths binds exact upgrade paths to their service IDs.
	WebSocketPaths map[string]string `json:"-"`
}

type CookiePolicy struct {
	Paths    []string
	Domains  []string
	SameSite string `json:"same_site"`
}

type browserPolicy struct {
	origins   map[string]bool
	inline    map[string]bool
	cookies   map[string]ownedCookie
	sse       map[string]string
	websocket map[string]string
}

type ownedCookie struct {
	owner    string
	paths    []string
	domains  []string
	sameSite http.SameSite
}

func newBrowserPolicy(c BrowserConfig) (*browserPolicy, error) {
	if len(c.AllowedOrigins) == 0 {
		return nil, ErrConfig
	}
	p := &browserPolicy{origins: make(map[string]bool), inline: make(map[string]bool), cookies: make(map[string]ownedCookie)}
	p.sse = make(map[string]string, len(c.SSEPaths))
	for path, service := range c.SSEPaths {
		if normalized, err := v1.NormalizePrefix(path); err != nil || normalized != path || path == "/" || !peeridentity.ValidID(service, 64) {
			return nil, ErrConfig
		}
		p.sse[path] = service
	}
	p.websocket = make(map[string]string, len(c.WebSocketPaths))
	for path, service := range c.WebSocketPaths {
		if normalized, err := v1.NormalizePrefix(path); err != nil || normalized != path || path == "/" || !peeridentity.ValidID(service, 64) || p.sse[path] != "" {
			return nil, ErrConfig
		}
		p.websocket[path] = service
	}
	for _, origin := range c.AllowedOrigins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || !httpguts.ValidHostHeader(u.Host) || origin != "https://"+u.Host {
			return nil, ErrConfig
		}
		p.origins[origin] = true
	}
	types := c.APIInlineTypes
	if len(types) == 0 {
		types = []string{"application/json", "application/problem+json"}
	}
	for _, configured := range types {
		media, params, err := mime.ParseMediaType(configured)
		if err != nil || media != configured || len(params) != 0 || !safeInlineType(media) {
			return nil, ErrConfig
		}
		p.inline[media] = true
	}
	for name := range c.CookiePolicies {
		if c.CookieOwners[name] == "" {
			return nil, ErrConfig
		}
	}
	for name, owner := range c.CookieOwners {
		if len(name) == 0 || len(name) > 128 || !httpguts.ValidHeaderFieldName(name) || !peeridentity.ValidID(owner, 64) {
			return nil, ErrConfig
		}
		rule, configured := c.CookiePolicies[name]
		cookie := ownedCookie{owner: owner, sameSite: http.SameSiteLaxMode, paths: slices.Clone(rule.Paths)}
		if configured && len(rule.Paths) == 0 {
			return nil, ErrConfig
		}
		for _, path := range rule.Paths {
			if normalized, err := v1.NormalizePrefix(path); err != nil || normalized != path {
				return nil, ErrConfig
			}
		}
		for _, domain := range rule.Domains {
			domain = normalizedDomain(domain)
			if !validCookieDomain(domain) {
				return nil, ErrConfig
			}
			cookie.domains = append(cookie.domains, domain)
		}
		switch rule.SameSite {
		case "", "Lax":
		case "Strict":
			cookie.sameSite = http.SameSiteStrictMode
		case "None":
			cookie.sameSite = http.SameSiteNoneMode
		default:
			return nil, ErrConfig
		}
		p.cookies[name] = cookie
	}
	return p, nil
}

func safeInlineType(media string) bool {
	if !strings.Contains(media, "/") || strings.ContainsAny(media, "*") || strings.HasSuffix(media, "+xml") {
		return false
	}
	switch media {
	case "text/html", "application/xhtml+xml", "text/javascript", "application/javascript", "application/x-javascript",
		"application/ecmascript", "text/ecmascript", "text/event-stream", "text/xml", "application/xml", "image/svg+xml":
		return false
	default:
		return true
	}
}

func (p *browserPolicy) allowRequest(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return len(r.Header.Values("Cookie")) == 0
	}
	return len(origins) == 1 && p.origins[origins[0]]
}

func (p *browserPolicy) response(r *http.Response, route registry.Decision, host, rawURI string, allowSSE bool) error {
	contentTypes := r.Header.Values("Content-Type")
	media := ""
	if len(contentTypes) == 1 {
		if parsed, _, err := mime.ParseMediaType(contentTypes[0]); err == nil {
			media = parsed
		}
	}
	if media == "text/event-stream" && (!allowSSE || r.StatusCode != http.StatusOK) {
		return errPublicStream
	}
	var cookies []string
	for name, values := range r.Header {
		if strings.EqualFold(name, "set-cookie") {
			cookies = append(cookies, values...)
		}
	}
	sanitizeBrowserHeaders(r.Header)
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	if route.Prefix != "/" && r.StatusCode != http.StatusSwitchingProtocols {
		r.Header.Set("Content-Security-Policy", "default-src 'none'; sandbox")
		if media == "text/event-stream" {
			r.Header.Set("Cache-Control", "no-store")
		} else if !p.inline[media] {
			r.Header.Set("Content-Type", "application/octet-stream")
			r.Header.Set("Content-Disposition", "attachment")
		}
	}
	for _, raw := range cookies {
		if cookie := p.cookie(raw, route, host, rawURI); cookie != nil {
			r.Header.Add("Set-Cookie", cookie.String())
		}
	}
	return nil
}

func (p *browserPolicy) cookie(raw string, route registry.Decision, authority, rawURI string) *http.Cookie {
	parsed, err := http.ParseSetCookie(raw)
	if err != nil || len(parsed.Unparsed) != 0 || !uniqueCookieAttributes(raw) {
		return nil
	}
	policy, known := p.cookies[parsed.Name]
	if !known || policy.owner != route.ServiceID {
		return nil
	}
	isHostCookie := strings.HasPrefix(strings.ToLower(parsed.Name), "__host-")
	if isHostCookie && (parsed.Path != "/" || parsed.Domain != "") {
		return nil
	}
	if parsed.Path == "" {
		u, err := url.ParseRequestURI(rawURI)
		if err != nil {
			return nil
		}
		path := u.EscapedPath()
		parsed.Path = "/"
		if cut := strings.LastIndexByte(path, '/'); cut > 0 {
			parsed.Path = path[:cut]
		}
	}
	path, err := v1.NormalizePrefix(parsed.Path)
	if err != nil {
		return nil
	}
	if len(policy.paths) == 0 && !v1.MatchesPrefix(route.Prefix, path) ||
		len(policy.paths) != 0 && !slices.ContainsFunc(policy.paths, func(prefix string) bool { return v1.MatchesPrefix(prefix, path) }) {
		return nil
	}
	if parsed.Domain != "" {
		domain := normalizedDomain(parsed.Domain)
		host := (&url.URL{Host: authority}).Hostname()
		host = strings.ToLower(host)
		if !slices.Contains(policy.domains, domain) || host != domain && !strings.HasSuffix(host, "."+domain) {
			return nil
		}
		parsed.Domain = domain
	}
	parsed.Secure, parsed.HttpOnly, parsed.SameSite = true, true, policy.sameSite
	if parsed.Valid() != nil {
		return nil
	}
	return parsed
}

func uniqueCookieAttributes(raw string) bool {
	_, rest, _ := strings.Cut(raw, ";")
	seen := make(map[string]bool)
	for _, attribute := range strings.Split(rest, ";") {
		name, _, _ := strings.Cut(attribute, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

func normalizedDomain(domain string) string {
	return strings.TrimPrefix(strings.ToLower(domain), ".")
}

func validCookieDomain(domain string) bool {
	if domain == "" || !strings.Contains(domain, ".") || strings.HasSuffix(domain, ".") || net.ParseIP(domain) != nil {
		return false
	}
	probe := &http.Cookie{Name: "test", Domain: domain}
	if probe.Valid() != nil {
		return false
	}
	suffix, _ := publicsuffix.PublicSuffix(domain)
	return suffix != domain
}
