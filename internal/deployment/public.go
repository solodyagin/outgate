package deployment

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/solodyagin/outgate/internal/config"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/publichttp"
	"github.com/solodyagin/outgate/internal/tlsfiles"
)

// OpenPublicFrontend prepares a dedicated public HTTPS server for the trusted
// SPA upstream. The caller owns its listener and shutdown before shared runtime
// shutdown. This component does not publish a complete production deployment.
func OpenPublicFrontend(ctx context.Context, doc *config.Document, runtime *gateway.Runtime) (*http.Server, error) {
	if ctx == nil || doc == nil || doc.Mode() != "production" || runtime == nil {
		return nil, ErrProfile
	}
	var input struct {
		Server struct {
			Addr        string `json:"https_addr"`
			TLS         pairFiles
			Authorities []string `json:"allowed_authorities"`
			Proxies     []string `json:"trusted_proxy_cidrs"`
			Header      string   `json:"read_header_timeout"`
			Bytes       int      `json:"max_header_bytes"`
			Fields      int      `json:"max_header_fields"`
			RequestLine int      `json:"max_request_line_bytes"`
		}
		Upstream struct {
			URL string
			CA  string `json:"ca_file"`
		}
		Security struct {
			Browser struct {
				publichttp.BrowserConfig
				CSP            string `json:"frontend_csp"`
				ServiceWorkers bool   `json:"service_workers_enabled"`
			}
		}
	}
	input.Server.Addr = ":8443"
	input.Server.Header = "5s"
	input.Server.Bytes = 32768
	input.Server.Fields = 100
	input.Server.RequestLine = 8192
	data, err := json.Marshal(doc.Values())
	if err != nil {
		return nil, ErrProfile
	}
	defer clear(data)
	if json.Unmarshal(data, &input) != nil || len(input.Server.Proxies) != 0 || input.Security.Browser.ServiceWorkers {
		return nil, ErrProfile
	}
	header, err := time.ParseDuration(input.Server.Header)
	if err != nil || header <= 0 {
		return nil, ErrProfile
	}
	bound, err := BindHTTPPolicy(doc, gateway.Config{})
	if err != nil {
		return nil, err
	}
	cert, err := tlsfiles.LoadServer(ctx, input.Server.TLS.Cert, input.Server.TLS.Key)
	if err != nil {
		return nil, safeError(ctx)
	}
	for _, authority := range input.Server.Authorities {
		if cert.Certificate.Leaf.VerifyHostname(authorityName(authority)) != nil {
			return nil, ErrProfile
		}
	}
	roots, rootsUntil, err := tlsfiles.LoadRoots(ctx, input.Upstream.CA)
	if err != nil {
		return nil, safeError(ctx)
	}
	return runtime.NewPublicFrontend(publichttp.Config{
		Addr: input.Server.Addr, Certificate: cert.Certificate, CertificateUntil: cert.ValidUntil,
		Authorities: input.Server.Authorities, Upstream: input.Upstream.URL, UpstreamRoots: roots, UpstreamRootsUntil: rootsUntil,
		Browser: &input.Security.Browser.BrowserConfig, FrontendCSP: input.Security.Browser.CSP, ReadHeaderTimeout: header, MaxHeaderBytes: input.Server.Bytes,
		MaxHeaderFields: input.Server.Fields, MaxRequestLineBytes: input.Server.RequestLine, HTTP: bound.Service.HTTP,
	})
}
