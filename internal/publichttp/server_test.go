package publichttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/servicecall"
)

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPublicFrontendRoutesAndProxiesOverHTTPS(t *testing.T) {
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			var calls atomic.Int64
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/slow" {
					<-r.Context().Done()
					return
				}
				if r.URL.Path == "/large" {
					w.Header().Set("Content-Length", "513")
					_, _ = io.WriteString(w, strings.Repeat("x", 513))
					return
				}
				if r.URL.Path == "/asset-missing" {
					http.NotFound(w, r)
					return
				}
				if r.URL.Path == "/move" {
					http.Redirect(w, r, "/asset-missing", http.StatusFound)
					return
				}
				if r.RequestURI != "/app/%66oo?b=%2b&b=&a=3" ||
					r.Header.Get("X-Forwarded-Host") != "gateway.test" || r.Header.Get("X-Forwarded-Proto") != "https" ||
					r.Header.Get("X-Forwarded-For") == "spoofed" || r.Header.Get("Forwarded") != "" ||
					r.Header.Get("X-User-ID") != "" || r.Header.Get("X-Tunnel-Instance") != "" || r.Header.Get("X-Forwarded-Prefix") != "" ||
					r.Header.Get("Authorization") != "Bearer user" || r.Header.Get("Cookie") != "session=app" ||
					r.Header.Get("X-Request-ID") != "request-1" || r.Header.Get("X-Hop-Header") != "" {
					t.Error("upstream received unexpected request metadata")
				}
				w.Header().Set("ETag", `"release-1"`)
				w.Header().Set("Cache-Control", "no-cache")
				w.Header().Set("Set-Cookie", "session=ignored")
				w.Header().Set("Access-Control-Allow-Origin", "*")
				w.Header().Set("Service-Worker-Allowed", "/")
				w.Header().Set("X-Request-ID", "upstream-id")
				_, _ = io.WriteString(w, "<html>SPA</html>")
			}))
			upstream.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
			upstream.StartTLS()
			t.Cleanup(upstream.Close)
			roots := x509.NewCertPool()
			roots.AddCert(upstream.Certificate())
			routes, err := registry.New(registry.Config{
				ReservedAPIPrefixes: []string{"/api"},
				Services: map[string]registry.ServiceConfig{
					"receiver": {AllowedPaths: []string{"/api/v1"}, Rollout: registry.Rollout{Stable: "v1"}},
					"frontend": {AllowedPaths: []string{"/"}, Rollout: registry.Rollout{Stable: "v1"}},
				},
				FrontendService: "frontend", FrontendEnabled: true,
			})
			require(t, err)
			register := func(id, path string) {
				t.Helper()
				reg := v1.Register{Type: "register", ProtocolVersion: 1, Capabilities: v1.BaselineCapabilities(), RequiredCapabilities: v1.BaselineCapabilities(),
					ServiceID: id, InstanceID: id + "-1", Version: "v1", Paths: []string{path}, PathMode: "preserve", MaxConcurrentRequests: 1}
				result, err := routes.RegisterAuthorized(reg, registry.QUIC)
				require(t, err)
				_, err = routes.BindTransport(result.Session, reg, registry.QUIC)
				require(t, err)
				require(t, routes.SetReady(result.Session, true))
				require(t, routes.ActivateAuthorized(id, path, routes.Revision()))
			}
			register("receiver", "/api/v1")
			var unavailable atomic.Bool
			cfg := Config{
				Certificate: upstream.TLS.Certificates[0], CertificateUntil: time.Now().Add(time.Hour),
				Authorities: []string{"gateway.test"}, Upstream: upstream.URL, UpstreamRoots: roots, UpstreamRootsUntil: time.Now().Add(time.Hour),
				Routes: routes, Ready: func(context.Context) error {
					if unavailable.Load() {
						return errors.New("not ready")
					}
					return nil
				},
				FrontendCSP: "script-src 'self'; connect-src 'self'; frame-ancestors 'none'", ReadHeaderTimeout: time.Second,
				MaxHeaderBytes: 32768, MaxHeaderFields: 100, MaxRequestLineBytes: 8192,
				HTTP: servicecall.HTTPPolicy{ResponseHeaderTimeout: 400 * time.Millisecond, MaxRequestBodyBytes: 128, MaxResponseBodyBytes: 512},
			}
			configured, err := NewServer(cfg)
			require(t, err)
			public := httptest.NewUnstartedServer(configured.Handler)
			public.TLS = configured.TLSConfig
			public.Config.ReadHeaderTimeout, public.Config.MaxHeaderBytes = configured.ReadHeaderTimeout, configured.MaxHeaderBytes
			public.EnableHTTP2 = protocol == "HTTP/2.0"
			public.StartTLS()
			t.Cleanup(public.Close)
			client := public.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			client.Timeout = 3 * time.Second
			send := func(method, path, authority string, headers http.Header, body io.Reader, status int) string {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), method, public.URL+path, body)
				require(t, err)
				req.Host = authority
				for key, values := range headers {
					req.Header[key] = values
				}
				response, err := client.Do(req)
				require(t, err)
				defer response.Body.Close()
				if response.Proto != protocol || response.StatusCode != status {
					t.Fatalf("protocol/status = %s/%d, want %s/%d", response.Proto, response.StatusCode, protocol, status)
				}
				data, err := io.ReadAll(response.Body)
				require(t, err)
				if response.Header.Get("X-Request-ID") == "" || response.Header.Get("Strict-Transport-Security") != "max-age=31536000" {
					t.Fatal("public response missing gateway metadata")
				}
				if status == 200 && (response.Header.Get("ETag") != `"release-1"` || response.Header.Get("Cache-Control") != "no-cache" ||
					response.Header.Get("Content-Security-Policy") != cfg.FrontendCSP || response.Header.Get("Set-Cookie") != "" ||
					response.Header.Get("Access-Control-Allow-Origin") != "" || response.Header.Get("Service-Worker-Allowed") != "" ||
					response.Header.Get("X-Request-ID") != "request-1") {
					t.Fatal("frontend response metadata was not filtered")
				}
				return string(data)
			}
			host := "gateway.test"
			for _, route := range []struct {
				path string
				code int
			}{{"/api", 404}, {"/api/v3/orders", 404}, {"/api/v1/items", 503}, {"/admin/routes", 404}, {"/outgate/discovery/services/receiver", 404}, {"/metrics", 404}} {
				send("GET", route.path, host, nil, nil, route.code)
			}
			send("GET", "/app", "unexpected.test", nil, nil, 421)
			send("GET", "/app", host, http.Header{"X-Outgate-Target-Service": {"receiver"}}, nil, 403)
			send("GET", "/app", host, http.Header{"Service-Worker": {"script"}}, nil, 403)
			send("POST", "/app", host, nil, strings.NewReader(strings.Repeat("x", 129)), 413)
			unavailable.Store(true)
			send("GET", "/app", host, nil, nil, 503)
			unavailable.Store(false)
			if calls.Load() != 0 {
				t.Fatal("a rejected request reached the SPA upstream")
			}
			headers := http.Header{
				"Authorization": {"Bearer user"}, "Cookie": {"session=app"}, "X-Request-Id": {"request-1"},
				"Forwarded": {"for=spoofed"}, "X-Forwarded-For": {"spoofed"}, "X-Forwarded-Prefix": {"/fake"},
				"X-User-Id": {"spoofed"}, "X-Tunnel-Instance": {"spoofed"},
			}
			if protocol == "HTTP/1.1" {
				headers.Set("Connection", "X-Hop-Header, X-Request-ID")
				headers.Set("X-Hop-Header", "spoofed")
			}
			if body := send("GET", "/app/%66oo?b=%2b&b=&a=3", host, headers, nil, 200); body != "<html>SPA</html>" {
				t.Fatal("unexpected SPA response")
			}
			send("GET", "/asset-missing", host, nil, nil, 404)
			send("GET", "/move", host, nil, nil, 302)
			send("GET", "/slow", host, nil, nil, 504)
			send("GET", "/large", host, nil, nil, 502)
			register("frontend", "/")
			send("GET", "/app/orders/1", host, nil, nil, 503)
			if calls.Load() != 5 {
				t.Fatal("request retried or switched to upstream after root activation")
			}
		})
	}
}
