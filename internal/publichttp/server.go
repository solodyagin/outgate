// Package publichttp serves the trusted frontend on a dedicated HTTPS listener.
package publichttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/transport/wss"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/servicecall"
	"golang.org/x/net/http/httpguts"
)

var (
	ErrConfig       = errors.New("outgate: invalid public HTTPS configuration")
	ErrForbidden    = errors.New("outgate: public route forbidden")
	errPublicStream = errors.New("outgate: public tunnel stream profile unavailable")
)

type Config struct {
	Addr                string
	Certificate         tls.Certificate
	CertificateUntil    time.Time
	Authorities         []string
	Upstream            string
	UpstreamRoots       *x509.CertPool
	UpstreamRootsUntil  time.Time
	FrontendCSP         string
	ReadHeaderTimeout   time.Duration
	MaxHeaderBytes      int
	MaxHeaderFields     int
	MaxRequestLineBytes int
	HTTP                servicecall.HTTPPolicy
	Browser             *BrowserConfig
	Resolve             func(context.Context, registry.Decision, string, string) (http.RoundTripper, error)
	Routes              *registry.Registry
	Ready               func(context.Context) error
}

type handler struct {
	config      Config
	authorities map[string]struct{}
	frontend    http.Handler
	browser     *browserPolicy
}

// NewServer prepares an HTTP/1.1 and HTTP/2 TLS listener. The supplied registry
// and health callback must refer to the same owned runtime.
func NewServer(c Config) (*http.Server, error) {
	origin, err := url.Parse(c.Upstream)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.RawPath != "" ||
		(origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || strings.Contains(c.Upstream, "#") ||
		!httpguts.ValidHostHeader(origin.Host) ||
		c.Routes == nil || c.Ready == nil || len(c.Certificate.Certificate) == 0 || c.Certificate.PrivateKey == nil ||
		!time.Now().Before(c.CertificateUntil) || c.UpstreamRoots == nil || !time.Now().Before(c.UpstreamRootsUntil) ||
		len(c.Authorities) < 1 || len(c.Authorities) > 256 || !validCSP(c.FrontendCSP) ||
		c.ReadHeaderTimeout <= 0 || c.MaxHeaderBytes < 1 || c.MaxHeaderBytes > 32768 ||
		c.MaxHeaderFields < 1 || c.MaxHeaderFields > 100 || c.MaxRequestLineBytes < 1 || c.MaxRequestLineBytes > 8192 {
		return nil, ErrConfig
	}
	h := &handler{config: c, authorities: make(map[string]struct{}, len(c.Authorities))}
	if (c.Browser == nil) != (c.Resolve == nil) {
		return nil, ErrConfig
	}
	if c.Browser != nil {
		h.browser, err = newBrowserPolicy(*c.Browser)
		if err != nil {
			return nil, err
		}
		h.config.Browser = nil // retain only the validated, detached policy
	}
	for _, authority := range c.Authorities {
		if v1.ValidateHTTPRequestMetadata("GET", authority, "/", []v1.Header{}) != nil {
			return nil, ErrConfig
		}
		h.authorities[authority] = struct{}{}
	}
	// A one-shot HTTP/1 connection to the fixed origin avoids replay by the
	// standard transport on a reused connection. Public ingress still uses h2.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		Protocols: protocols, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.UpstreamRoots.Clone()},
	}
	h.frontend, err = servicecall.NewHTTPForwarder(c.HTTP, transport, func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Scheme, pr.Out.URL.Host = origin.Scheme, origin.Host
		pr.Out.URL.RawQuery = pr.In.URL.RawQuery
		pr.Out.Host = origin.Host
		pr.Out.Header.Set("X-Request-ID", pr.In.Header.Get("X-Request-ID"))
		pr.SetXForwarded()
	}, frontendResponse)
	if err != nil {
		return nil, err
	}
	certificate := c.Certificate
	certificate.Certificate = slices.Clone(c.Certificate.Certificate)
	for i, der := range certificate.Certificate {
		certificate.Certificate[i] = slices.Clone(der)
	}
	return &http.Server{
		Addr: c.Addr, Handler: h, ReadHeaderTimeout: c.ReadHeaderTimeout, MaxHeaderBytes: c.MaxHeaderBytes,
		IdleTimeout: 30 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				if !time.Now().Before(c.CertificateUntil) {
					return nil, ErrConfig
				}
				return &certificate, nil
			},
		},
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := r.Header.Values("X-Request-ID")
	id := ""
	if len(requestID) == 1 && safeRequestID(requestID[0]) {
		id = requestID[0]
	} else {
		generated, err := uuid.NewRandom()
		if err != nil {
			deny(w, r, http.StatusServiceUnavailable)
			return
		}
		id = generated.String()
	}
	w.Header().Set("X-Request-ID", id)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	if r.TLS == nil || !time.Now().Before(h.config.CertificateUntil) {
		deny(w, r, http.StatusServiceUnavailable)
		return
	}
	if _, ok := h.authorities[r.Host]; !ok {
		deny(w, r, http.StatusMisdirectedRequest)
		return
	}
	u := r.URL
	if u == nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Opaque != "" || u.Fragment != "" ||
		u.RequestURI() != r.RequestURI || len(r.RequestURI)+len(r.Method)+len(r.Proto)+2 > h.config.MaxRequestLineBytes {
		deny(w, r, http.StatusBadRequest)
		return
	}
	path, err := v1.DecodeRoutePath(r.RequestURI)
	if err != nil {
		deny(w, r, http.StatusBadRequest)
		return
	}
	headerFields, headerBytes := 1, len("Host: ")+len(r.Host)+2
	for name, values := range r.Header {
		headerFields += len(values)
		for _, value := range values {
			headerBytes += len(name) + len(value) + 4
		}
		if headerFields > h.config.MaxHeaderFields || headerBytes > h.config.MaxHeaderBytes {
			deny(w, r, http.StatusRequestHeaderFieldsTooLarge)
			return
		}
		name = strings.ToLower(name)
		if strings.HasPrefix(name, "x-outgate-") || name == "signature" || name == "signature-input" {
			deny(w, r, http.StatusForbidden)
			return
		}
	}
	if len(r.Trailer) != 0 {
		deny(w, r, http.StatusBadRequest)
		return
	}
	websocket := h.browser != nil && h.browser.websocket[path] != ""
	if r.Method == http.MethodConnect || r.Method == http.MethodTrace || (!websocket && r.Header.Get("Upgrade") != "") || r.Header.Get("Service-Worker") != "" {
		deny(w, r, http.StatusForbidden)
		return
	}
	for _, prefix := range []string{"/admin", "/outgate", "/metrics", "/healthz", "/readyz"} {
		if v1.MatchesPrefix(prefix, path) {
			deny(w, r, http.StatusNotFound)
			return
		}
	}
	if h.browser != nil && !h.browser.allowRequest(r) {
		deny(w, r, http.StatusForbidden)
		return
	}
	ready, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	err = h.config.Ready(ready)
	readyErr := ready.Err()
	cancel()
	if err != nil || readyErr != nil {
		deny(w, r, http.StatusServiceUnavailable)
		return
	}
	decision := h.config.Routes.Lookup(r.RequestURI, "", nil)
	deadline := h.config.CertificateUntil
	if decision.Upstream && h.config.UpstreamRootsUntil.Before(deadline) {
		deadline = h.config.UpstreamRootsUntil
	}
	if !time.Now().Before(deadline) {
		deny(w, r, http.StatusServiceUnavailable)
		return
	}
	ctx, done := context.WithDeadline(r.Context(), deadline)
	defer done()
	r = r.Clone(ctx)
	for name := range r.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-user-") || strings.HasPrefix(lower, "x-tunnel-") || strings.HasPrefix(lower, "x-forwarded-") || lower == "forwarded" {
			delete(r.Header, name)
		}
	}
	r.Header.Set("X-Request-ID", id)
	if decision.Upstream {
		if websocket || h.browser != nil && h.browser.sse[path] != "" {
			deny(w, r, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Security-Policy", h.config.FrontendCSP)
		h.frontend.ServeHTTP(w, r)
		return
	}
	if decision.Session == nil || h.browser == nil {
		status := decision.Status
		if status == 0 {
			status = http.StatusServiceUnavailable
		}
		deny(w, r, status)
		return
	}
	h.serveTunnel(w, r, decision, path)
}

func (h *handler) serveTunnel(w http.ResponseWriter, r *http.Request, route registry.Decision, path string) {
	rawURI := r.RequestURI
	websocketService := h.browser.websocket[path]
	if websocketService != "" && !h.browser.allowWebSocket(r, route, path, websocketService) {
		deny(w, r, http.StatusForbidden)
		return
	}
	service, isSSE := h.browser.sse[path]
	allowSSE := isSSE && service == route.ServiceID && path == route.Prefix && r.Method == http.MethodGet
	if isSSE {
		origins := r.Header.Values("Origin")
		if !allowSSE || len(origins) > 1 || (len(origins) == 1 && !h.browser.origins[origins[0]]) {
			deny(w, r, http.StatusForbidden)
			return
		}
	}
	if v1.ValidateHTTPRequestMetadata(r.Method, r.Host, rawURI, []v1.Header{}) != nil {
		deny(w, r, http.StatusBadRequest)
		return
	}
	resolve := func(ctx context.Context, decision registry.Decision) (http.RoundTripper, error) {
		// The pinned SDK's ordinary handler only consumes the public URI.
		if decision.Session.Instance().PathMode == "strip" && decision.Prefix != "/" {
			return nil, servicecall.ErrNoReadyTunnel
		}
		admission, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		tunnel, err := h.config.Resolve(admission, decision, r.Method, rawURI)
		if err != nil {
			return nil, err
		}
		if admission.Err() != nil || h.config.Routes.CanDispatchRoute(decision, rawURI) != nil {
			return nil, servicecall.ErrNoReadyTunnel
		}
		return tunnel, nil
	}
	reassigned := false
	replace := func(ctx context.Context) (http.RoundTripper, error) {
		if reassigned || websocketService != "" || route.Session.Instance().Transport != registry.WSS {
			return nil, servicecall.ErrNoReadyTunnel
		}
		replacement, err := h.config.Routes.ReplaceDrainingRoute(route, rawURI)
		if err != nil {
			return nil, servicecall.ErrNoReadyTunnel
		}
		tunnel, err := resolve(ctx, replacement)
		if err != nil {
			return nil, err
		}
		reassigned, route = true, replacement
		return tunnel, nil
	}
	tunnel, err := resolve(r.Context(), route)
	if err != nil && !errors.Is(err, ErrForbidden) {
		tunnel, err = replace(r.Context())
	}
	if errors.Is(err, ErrForbidden) {
		deny(w, r, http.StatusForbidden)
		return
	}
	if err != nil {
		deny(w, r, http.StatusServiceUnavailable)
		return
	}

	setInstance := func(req *http.Request) {
		instance := route.Session.Instance()
		req.Header.Set("X-Tunnel-Instance", instance.InstanceID)
		req.Header.Set("X-Tunnel-Version", instance.Version)
	}
	rewrite := func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Scheme, pr.Out.URL.Host = "https", pr.In.Host
		pr.Out.URL.RawQuery = pr.In.URL.RawQuery
		pr.Out.Header.Set("X-Request-ID", pr.In.Header.Get("X-Request-ID"))
		pr.Out.Header.Set("X-Forwarded-Prefix", route.Prefix)
		setInstance(pr.Out)
		pr.SetXForwarded()
	}
	modify := func(response *http.Response) error {
		if route.Session.Instance().RewriteMountHeaders {
			if err := servicecall.RewriteMountResponse(route.Prefix, rawURI, response); err != nil {
				return err
			}
		}
		return h.browser.response(response, route, r.Host, rawURI, allowSSE)
	}
	if websocketService != "" {
		serveWebSocket(w, r, tunnel, rewrite, modify)
		return
	}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		target, ok := tunnel.(interface {
			RoundTripUnlessDraining(*http.Request) (*http.Response, error)
		})
		if !ok {
			return tunnel.RoundTrip(req)
		}
		response, err := target.RoundTripUnlessDraining(req)
		if err != wss.ErrDrainingBeforeSend {
			return response, err
		}
		// Only this transport result proves that even request_start was not
		// sent. Reuse the untouched body and reauthorize the new exact handle.
		next, err := replace(req.Context())
		if err != nil {
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return nil, servicecall.ErrNoReadyTunnel
		}
		out := req.Clone(req.Context())
		setInstance(out)
		return next.RoundTrip(out)
	})
	proxy, err := servicecall.NewHTTPForwarder(h.config.HTTP, transport, rewrite, modify)
	if err != nil {
		deny(w, r, http.StatusServiceUnavailable)
		return
	}
	if route.Prefix == "/" {
		w.Header().Set("Content-Security-Policy", h.config.FrontendCSP)
	}
	proxy.ServeHTTP(w, r)
}

func deny(w http.ResponseWriter, r *http.Request, status int) {
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	http.Error(w, http.StatusText(status), status)
}

func frontendResponse(r *http.Response) error {
	sanitizeBrowserHeaders(r.Header)
	return nil
}

func sanitizeBrowserHeaders(headers http.Header) {
	for name := range headers {
		lower := strings.ToLower(name)
		switch lower {
		case "set-cookie", "service-worker-allowed", "content-security-policy", "content-security-policy-report-only",
			"strict-transport-security", "x-content-type-options", "x-request-id", "clear-site-data", "alt-svc":
			delete(headers, name)
		default:
			if strings.HasPrefix(lower, "access-control-") {
				delete(headers, name)
			}
		}
	}
}

func safeRequestID(id string) bool {
	return len(id) > 0 && len(id) <= 128 && strings.IndexFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	}) == -1
}

func validCSP(policy string) bool {
	if len(policy) == 0 || len(policy) > 8192 || !httpguts.ValidHeaderFieldValue(policy) {
		return false
	}
	var script, connect, frame bool
	for _, directive := range strings.Split(strings.ToLower(policy), ";") {
		tokens := strings.Fields(directive)
		if len(tokens) < 2 {
			continue
		}
		switch tokens[0] {
		case "script-src":
			script = true
		case "connect-src":
			connect = true
		case "frame-ancestors":
			frame = true
		}
		if slices.Contains(tokens[1:], "'unsafe-inline'") || slices.Contains(tokens[1:], "'unsafe-eval'") || slices.Contains(tokens[1:], "*") {
			return false
		}
	}
	return script && connect && frame
}
