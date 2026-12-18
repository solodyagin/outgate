package publichttp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/transport/quiccontrol"
	"github.com/solodyagin/outgate-sdk/transport/quichttp"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/transport/quictunnel"
)

func nativeCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	require(t, err)
	leaf, err := x509.ParseCertificate(der)
	require(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots
}

func nativeTunnel(t *testing.T, cert tls.Certificate, roots *x509.CertPool, handler http.Handler) (http.RoundTripper, v1.Register) {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/protocol/v1/control-messages.json")
	require(t, err)
	var corpus struct{ Positive []json.RawMessage }
	require(t, json.Unmarshal(raw, &corpus))
	var reg v1.Register
	var ack v1.RegisterAck
	for _, message := range corpus.Positive {
		var kind struct{ Type string }
		require(t, json.Unmarshal(message, &kind))
		switch kind.Type {
		case "register":
			reg, err = v1.DecodeRegister(message)
			require(t, err)
		case "register_ack":
			ack, err = v1.DecodeRegisterAck(message)
			require(t, err)
		}
	}
	reg.PathMode, reg.RewriteMountHeaders = "preserve", false
	expiry := cert.Leaf.NotAfter.Unix()
	ack.CredentialExpiresAt = &expiry
	require(t, ack.ValidateForRegister(reg, v1.RegisterAckValidationOptions{}))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{v1.QUICALPN},
		Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}, nil)
	require(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	type accepted struct {
		session *quictunnel.Session
		err     error
	}
	acceptedSession := make(chan accepted, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			acceptedSession <- accepted{err: err}
			return
		}
		session, err := quictunnel.Accept(ctx, conn, quiccontrol.Options{}, func(_ context.Context, peer tls.ConnectionState, grant []byte, _ v1.Register) (v1.RegisterAck, error) {
			if len(peer.VerifiedChains) == 0 || string(grant) != "test-grant" {
				return v1.RegisterAck{}, errors.New("invalid test registration")
			}
			return ack, nil
		})
		acceptedSession <- accepted{session, err}
	}()
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{v1.QUICALPN},
		Certificates: []tls.Certificate{cert}, RootCAs: roots}, nil)
	require(t, err)
	t.Cleanup(func() { _ = conn.CloseWithError(quiccontrol.CodeNormal, "normal") })
	carrier, _, err := quiccontrol.Open(ctx, conn, quiccontrol.Options{}, []byte("test-grant"), reg)
	require(t, err)
	result := <-acceptedSession
	require(t, result.err)
	service, err := quichttp.NewService(carrier, handler)
	require(t, err)
	done := make(chan error, 1)
	go func() { done <- service.Serve() }()
	t.Cleanup(func() {
		_ = result.session.Close()
		_ = service.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("native service did not stop")
		}
	})
	return result.session, reg
}

func TestPublicBrowserPolicyThroughNativeTunnel(t *testing.T) {
	cert, roots := nativeCertificate(t)
	var dispatched atomic.Int32
	transport, reg := nativeTunnel(t, cert, roots, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatched.Add(1)
		if r.Host != "gateway.test" || r.Header.Get("X-Forwarded-Prefix") != "/api/v2" ||
			r.Header.Get("X-Tunnel-Instance") != "reports-1" || r.Header.Get("X-User-Id") != "" ||
			r.Header.Get("X-Outgate-Caller-Service") != "" || r.Header.Get("Signature") != "" ||
			r.Header.Get("Authorization") != "Bearer app-user" || r.Header.Get("Cookie") != "session=old" {
			t.Error("request crossed the browser identity boundary incorrectly")
		}
		switch r.URL.Path {
		case "/api/v2/unsafe":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<script>test-only</script>")
		case "/api/v2/events":
			w.Header().Set("Content-Type", "text/event-stream")
		case "/api/v2/login":
			if r.RequestURI != "/api/v2/%6cogin?keep=%2b&keep=" {
				t.Error("escaped target changed in native transport")
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Clear-Site-Data", `"cookies"`)
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Add("Set-Cookie", "session=new; Path=/api/v2; SameSite=None")
			w.Header().Add("Set-Cookie", "foreign=bad; Path=/api/v2")
			w.Header().Add("Set-Cookie", "session=wrong-path; Path=/api/v20")
			w.Header().Add("Set-Cookie", "session=duplicate-path; Path=/api/v20; Path=/api/v2")
			w.Header().Add("Set-Cookie", "session=wrong-domain; Path=/api/v2; Domain=wrong.test")
			w.Header().Add("Set-Cookie", "__Host-shared=valid; Path=/")
			w.Header().Add("Set-Cookie", "__Host-shared=bad; Path=/api/v2")
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			t.Error("unexpected tunnel path", r.URL.Path)
		}
	}))
	routes, err := registry.New(registry.Config{ReservedAPIPrefixes: []string{"/api"},
		Services: map[string]registry.ServiceConfig{reg.ServiceID: {AllowedPaths: reg.Paths, Rollout: registry.Rollout{Stable: reg.Version}}}})
	require(t, err)
	route, err := routes.RegisterAuthorized(reg, registry.QUIC)
	require(t, err)
	_, err = routes.BindTransport(route.Session, reg, registry.QUIC)
	require(t, err)
	require(t, routes.SetReady(route.Session, true))
	require(t, routes.ActivateAuthorized(reg.ServiceID, "/api/v2", routes.Revision()))
	server, err := NewServer(Config{
		Certificate: cert, CertificateUntil: cert.Leaf.NotAfter, Authorities: []string{"gateway.test"},
		Upstream: "https://127.0.0.1:1", UpstreamRoots: roots, UpstreamRootsUntil: cert.Leaf.NotAfter,
		FrontendCSP: "script-src 'self'; connect-src 'self'; frame-ancestors 'none'", ReadHeaderTimeout: time.Second,
		MaxHeaderBytes: 32768, MaxHeaderFields: 100, MaxRequestLineBytes: 8192,
		Routes: routes, Ready: func(context.Context) error { return nil },
		Browser: &BrowserConfig{
			AllowedOrigins: []string{"https://gateway.test"},
			CookieOwners:   map[string]string{"session": reg.ServiceID, "__Host-shared": reg.ServiceID, "foreign": "another-service"},
			CookiePolicies: map[string]CookiePolicy{
				"session":       {Paths: []string{"/api/v2"}, SameSite: "Strict"},
				"__Host-shared": {Paths: []string{"/"}},
			},
		},
		Resolve: func(_ context.Context, decision registry.Decision, method, uri string) (http.RoundTripper, error) {
			if decision.Session != route.Session {
				t.Error("selected a different session")
				return nil, ErrConfig
			}
			if uri == "/api/v2/internal" {
				return nil, ErrForbidden
			}
			return transport, nil
		},
	})
	require(t, err)
	listener := httptest.NewUnstartedServer(server.Handler)
	listener.TLS = server.TLSConfig
	listener.EnableHTTP2 = true
	listener.StartTLS()
	t.Cleanup(listener.Close)
	client := listener.Client()
	client.Timeout = 4 * time.Second
	send := func(method, path string, origins []string, status int) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, listener.URL+path, nil)
		require(t, err)
		req.Host = "gateway.test"
		req.Header.Set("Authorization", "Bearer app-user")
		req.Header.Set("Cookie", "session=old")
		req.Header.Set("X-User-Id", "untrusted")
		if origins != nil {
			req.Header["Origin"] = origins
		}
		res, err := client.Do(req)
		require(t, err)
		defer res.Body.Close()
		_, err = io.Copy(io.Discard, res.Body)
		require(t, err)
		if res.StatusCode != status {
			t.Fatalf("%s %s: got %d, want %d", method, path, res.StatusCode, status)
		}
		return res
	}
	login := "/api/v2/%6cogin?keep=%2b&keep="
	send("POST", login, nil, 403)
	send("POST", login, []string{"https://other.test"}, 403)
	send("POST", login, []string{"https://gateway.test", "https://gateway.test"}, 403)
	send("GET", "/api/v2/internal", nil, 403)
	if dispatched.Load() != 0 {
		t.Fatal("denied request dispatched")
	}
	response := send("POST", login, []string{"https://gateway.test"}, 200)
	cookies := response.Header.Values("Set-Cookie")
	if len(cookies) != 2 || !strings.Contains(cookies[0], "session=new; Path=/api/v2") ||
		!strings.Contains(cookies[0], "HttpOnly; Secure; SameSite=Strict") || !strings.HasPrefix(cookies[1], "__Host-shared=valid; Path=/") ||
		response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Clear-Site-Data") != "" ||
		response.Header.Get("Access-Control-Allow-Origin") != "" || response.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("public response filter failed")
	}
	html := send("GET", "/api/v2/unsafe", nil, 200)
	if html.Header.Get("Content-Type") != "application/octet-stream" || html.Header.Get("Content-Disposition") != "attachment" {
		t.Fatal("unsafe API response was published inline")
	}
	send("GET", "/api/v2/events", nil, 502)
	if dispatched.Load() != 3 {
		t.Fatal("public tunnel exchange repeated a request")
	}
}
