package servicecall

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/resourcebudget"
)

// Real JWT + call signature + mTLS on two listeners sharing a stream pool.
// Nonces have already been committed at SSE response admission; rejection must
// not retry the dispatched operation. Cancellation cannot free blocked cleanup.
func TestSignedSSEBudgetSharedSessionAndCleanup(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP1", true: "HTTP2"}[h2], func(t *testing.T) {
			f := testFixture(t)
			pool, err := resourcebudget.NewStreams(resourcebudget.StreamLimits{Total: 3, PerSession: 1})
			must(t, err)
			f.config.Streams = pool
			f.config.Requests = requestPool(t, 6, 6)
			f.config.Issuer = streamIssuerFromJWKS(t, key)
			f.config.Authorize = func(_ context.Context, call Call) (time.Time, error) {
				if call.HasUser && (call.User.Issuer != "https://issuer.test" || call.User.SessionID == "") {
					return time.Time{}, ErrForbidden
				}
				return time.Now().Add(time.Minute), nil
			}
			release := make(chan struct{})
			entered := make(chan struct{}, 4)
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			var sends atomic.Int32
			customTransport(f, func(r *http.Request) (*http.Response, error) {
				_, err := io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
				if err != nil {
					return nil, err
				}
				var body io.ReadCloser = &streamCleanupBody{ctx: r.Context(), entered: entered, release: release}
				if n := sends.Add(1); n == 2 || n == 5 {
					body = io.NopCloser(strings.NewReader(""))
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"Text/Event-Stream; charset=utf-8"}}, Body: body, ContentLength: -1}, nil
			})
			var servers []*httptest.Server
			defer func() {
				unblock()
				for _, s := range servers {
					s.Close()
				}
			}()
			start := func() (string, *http.Client) {
				conf, err := NewServer(f.config)
				must(t, err)
				server := httptest.NewUnstartedServer(conf.Handler)
				server.TLS = conf.TLSConfig
				server.EnableHTTP2 = h2
				server.StartTLS()
				servers = append(servers, server)
				tr := &http.Transport{TLSClientConfig: f.clientTLS, ForceAttemptHTTP2: h2}
				t.Cleanup(tr.CloseIdleConnections)
				return server.URL, &http.Client{Transport: tr, Timeout: 3 * time.Second}
			}
			first, c1 := start()
			second, c2 := start()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			request := func(address, sid string) *http.Request {
				req := signedRequest(t, address, publicURI, callerID, 0, f.call)
				if sid != "" {
					signStreamUser(t, f, key, req, sid)
				}
				return req.WithContext(ctx)
			}
			one, err := c1.Do(request(first, "sid-a"))
			must(t, err)
			defer one.Body.Close()
			if one.StatusCode != 200 || h2 && one.ProtoMajor != 2 {
				t.Fatal("first stream", one.StatusCode, one.Proto)
			}
			// Same verified sid on another listener is still capped.
			rejected, err := c2.Do(request(second, "sid-a"))
			must(t, err)
			_ = rejected.Body.Close()
			if rejected.StatusCode != 429 || rejected.Header.Get("Retry-After") != "1" {
				t.Fatal("session ceiling", rejected.StatusCode)
			}
			two, err := c2.Do(request(second, "sid-b"))
			must(t, err)
			defer two.Body.Close()
			if two.StatusCode != 200 {
				t.Fatal("different sid denied", two.StatusCode)
			}
			three, err := c2.Do(request(second, ""))
			must(t, err)
			defer three.Body.Close()
			if three.StatusCode != 200 {
				t.Fatal("background denied", three.StatusCode)
			}
			if pool.Stats() != (resourcebudget.StreamStats{Streams: 3, Sessions: 2}) {
				t.Fatal("identity mapping", pool.Stats())
			}
			rejected, err = c1.Do(request(first, "sid-c"))
			must(t, err)
			_ = rejected.Body.Close()
			if rejected.StatusCode != 429 || rejected.Header.Get("Retry-After") != "1" {
				t.Fatal("total ceiling", rejected.StatusCode)
			}
			cancel()
			_ = one.Body.Close()
			_ = two.Body.Close()
			_ = three.Body.Close()
			for range 3 {
				select {
				case <-entered:
				case <-time.After(time.Second):
					t.Fatal("cleanup not reached")
				}
			}
			if pool.Stats().Streams != 3 {
				t.Fatal("cancel released actual owners", pool.Stats())
			}
			unblock()
			deadline := time.Now().Add(time.Second)
			for pool.Stats() != (resourcebudget.StreamStats{}) {
				if time.Now().After(deadline) {
					t.Fatal("stream leak", pool.Stats())
				}
				time.Sleep(time.Millisecond)
			}
			waitRequestStats(t, f.config.Requests, resourcebudget.RequestStats{})
			if f.replay.count() != 5 {
				t.Fatal("response admission retried or skipped nonce", f.replay.count())
			}
		})
	}
}

type streamCleanupBody struct {
	ctx     context.Context
	entered chan<- struct{}
	release <-chan struct{}
}

func (b *streamCleanupBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (b *streamCleanupBody) Close() error             { b.entered <- struct{}{}; <-b.release; return nil }

// A real HTTPS issuer source exercises the published pinned SDK before signed
// JWT/call/mTLS admission. The fixture still supplies explicit test policy and
// in-memory replay, so this is not production authority or durable acceptance.
func streamIssuerFromJWKS(t *testing.T, key *rsa.PrivateKey) *delegation.Verifier {
	t.Helper()
	var fetches atomic.Int32
	issuer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if r.Method != "GET" || r.URL.RequestURI() != "/jwks" {
			t.Error("unexpected JWKS fetch")
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "test-key", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	}))
	issuer.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	issuer.StartTLS()
	t.Cleanup(issuer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(issuer.Certificate())
	loader, err := delegation.NewJWKSLoader(delegation.JWKSConfig{URL: issuer.URL + "/jwks", Roots: roots})
	must(t, err)
	t.Cleanup(func() {
		must(t, loader.Shutdown(context.Background()))
		if fetches.Load() != 1 {
			t.Error("business requests triggered additional JWKS fetches")
		}
	})
	keys, err := loader.Load(t.Context())
	must(t, err)
	verifier, err := delegation.New(delegation.Config{Issuer: "https://issuer.test", Claims: delegation.ClaimMap{UserID: "sub", Roles: "roles", SessionID: "sid"}, Keys: keys})
	must(t, err)
	return verifier
}

func signStreamUser(t *testing.T, f *fixture, key *rsa.PrivateKey, req *http.Request, sid string) {
	t.Helper()
	now := time.Now()
	payload, err := json.Marshal(map[string]any{"iss": "https://issuer.test", "aud": targetID, "sub": "user", "act": map[string]string{"sub": callerID}, "sid": sid, "jti": "token-" + sid, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "roles": []string{"reader"}})
	must(t, err)
	message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test-key","typ":"outgate-delegation+jwt"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	must(t, err)
	req.Header.Set("X-Outgate-User-Assertion", message+"."+base64.RawURLEncoding.EncodeToString(signature))
	req.Header.Set("X-Outgate-Context-Headers", `["x-user-id","x-user-roles"]`)
	req.Header.Set("X-User-Id", "user")
	req.Header.Set("X-User-Roles", `["reader"]`)
	resignStreamRequest(t, f, req)
}
func resignStreamRequest(t *testing.T, f *fixture, req *http.Request) {
	t.Helper()
	fields := []v1.Header{}
	for name, values := range req.Header {
		if strings.EqualFold(name, "Signature") || strings.EqualFold(name, "Signature-Input") {
			continue
		}
		for _, value := range values {
			fields = append(fields, v1.Header{strings.ToLower(name), value})
		}
	}
	profile, err := httpsig.New(httpsig.Config{Leg: httpsig.Call})
	must(t, err)
	signature, err := profile.Sign(httpsig.Request{Method: req.Method, Scheme: "https", Authority: req.Host, RawURI: req.URL.RequestURI(), Headers: fields}, f.call.ID, f.call.Secret, time.Now())
	must(t, err)
	req.Header.Set("Signature", signature.Signature)
	req.Header.Set("Signature-Input", signature.SignatureInput)
}

func TestStreamBudgetZeroAndClassifier(t *testing.T) {
	f := testFixture(t)
	f.config.Streams = &resourcebudget.StreamBudget{}
	if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
		t.Fatal("zero stream budget", err)
	}
	for _, value := range []string{"text/event-stream", "TEXT/EVENT-STREAM; charset=utf-8", "text/event-stream; malformed"} {
		if !isEventStream(http.Header{"Content-Type": {value}}) {
			t.Fatal(value)
		}
	}
	if !isEventStream(http.Header{"Content-Type": {"text/plain", "text/event-stream"}}) {
		t.Fatal("duplicate bypass")
	}
	for _, value := range []string{"text/plain", "text/event-streaming", ""} {
		if isEventStream(http.Header{"Content-Type": {value}}) {
			t.Fatal(value)
		}
	}
}

func TestSSEBudgetRetainsAsyncUpload(t *testing.T) {
	f := testFixture(t)
	pool, err := resourcebudget.NewStreams(resourcebudget.StreamLimits{Total: 1, PerSession: 1})
	must(t, err)
	f.config.Streams = pool
	upload := make(chan io.ReadCloser, 1)
	var calls atomic.Int32
	customTransport(f, func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			upload <- r.Body
		} else {
			_ = r.Body.Close()
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2}, nil
	})
	configured, err := NewServer(f.config)
	must(t, err)
	address, client := runServer(t, configured, f.clientTLS)
	response, err := client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
	must(t, err)
	_, err = io.Copy(io.Discard, response.Body)
	must(t, err)
	_ = response.Body.Close()
	body := <-upload
	defer body.Close()
	if pool.Stats().Streams != 1 {
		t.Fatal("pending upload released stream", pool.Stats())
	}
	response, err = client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
	must(t, err)
	_ = response.Body.Close()
	if response.StatusCode != 429 {
		t.Fatal("pending upload bypass", response.StatusCode)
	}
	must(t, body.Close())
	deadline := time.Now().Add(time.Second)
	for pool.Stats() != (resourcebudget.StreamStats{}) {
		if time.Now().After(deadline) {
			t.Fatal("upload leak", pool.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestStreamOwnerReadOutlivesClose(t *testing.T) {
	pool, err := resourcebudget.NewStreams(resourcebudget.StreamLimits{Total: 1, PerSession: 1})
	must(t, err)
	lease, err := pool.Acquire(resourcebudget.UserSession{})
	must(t, err)
	owner := &requestOwner{refs: 1, stream: lease}
	source := &readAfterClose{entered: make(chan struct{}), release: make(chan struct{})}
	body := owner.track(source)
	finished := make(chan struct{})
	go func() { defer close(finished); _, _ = body.Read(make([]byte, 1)) }()
	<-source.entered
	must(t, body.Close())
	owner.release()
	if pool.Stats().Streams != 1 {
		t.Error("Close released active stream Read")
	}
	close(source.release)
	<-finished
	if pool.Stats() != (resourcebudget.StreamStats{}) {
		t.Fatal("read leak", pool.Stats())
	}
}

func TestStreamBudgetDoesNotChargeOrdinaryOrBodyless(t *testing.T) {
	for _, tc := range []struct {
		method      string
		status      int
		contentType string
	}{
		{"POST", 200, "application/json"}, {"HEAD", 200, "text/event-stream"}, {"POST", 204, "text/event-stream"}, {"POST", 304, "text/event-stream"},
	} {
		t.Run(tc.method+http.StatusText(tc.status)+tc.contentType, func(t *testing.T) {
			f := testFixture(t)
			pool, err := resourcebudget.NewStreams(resourcebudget.StreamLimits{Total: 1, PerSession: 1})
			must(t, err)
			lease, err := pool.Acquire(resourcebudget.UserSession{})
			must(t, err)
			defer lease.Release()
			f.config.Streams = pool
			f.config.Authorize = func(context.Context, Call) (time.Time, error) { return time.Now().Add(time.Minute), nil }
			customTransport(f, func(r *http.Request) (*http.Response, error) {
				_ = r.Body.Close()
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.contentType}}, Body: http.NoBody}, nil
			})
			configured, err := NewServer(f.config)
			must(t, err)
			address, client := runServer(t, configured, f.clientTLS)
			req := signedRequest(t, address, publicURI, callerID, 0, f.call)
			req.Method = tc.method
			resignStreamRequest(t, f, req)
			response, err := client.Do(req)
			must(t, err)
			_ = response.Body.Close()
			if response.StatusCode != tc.status || pool.Stats() != (resourcebudget.StreamStats{Streams: 1}) {
				t.Fatal("ordinary response charged", response.StatusCode, pool.Stats())
			}
		})
	}
}

// Custom mount rewriting can change Content-Type; quota applies to the headers
// the caller actually receives, rather than the transport's original response.
func TestStreamAdmissionAfterResponseRewrite(t *testing.T) {
	f := testFixture(t)
	routes, err := registry.New(registry.Config{Services: map[string]registry.ServiceConfig{targetID: {AllowedPaths: []string{"/api"}, Rollout: registry.Rollout{Stable: "v1"}}}})
	must(t, err)
	reg := v1.Register{Type: "register", ProtocolVersion: 1, Capabilities: v1.BaselineCapabilities(), RequiredCapabilities: v1.BaselineCapabilities(), ServiceID: targetID, InstanceID: "target-1", Version: "v1", Paths: []string{"/api"}, PathMode: "strip", RewriteMountHeaders: true, MaxConcurrentRequests: 4}
	registered, err := routes.RegisterAuthorized(reg, registry.QUIC)
	must(t, err)
	_, err = routes.BindTransport(registered.Session, reg, registry.QUIC)
	must(t, err)
	must(t, routes.SetReady(registered.Session, true))
	must(t, routes.ActivateAuthorized(targetID, "/api", routes.Revision()))
	f.selected, f.config.Routes = registered.Session, routes
	pool, err := resourcebudget.NewStreams(resourcebudget.StreamLimits{Total: 1, PerSession: 1})
	must(t, err)
	f.config.Streams = pool
	lease, err := pool.Acquire(resourcebudget.UserSession{})
	must(t, err)
	defer lease.Release()
	f.config.RewriteResponse = func(_ registry.Decision, response *http.Response) error {
		response.Header.Set("Content-Type", "text/event-stream")
		return nil
	}
	customTransport(f, func(r *http.Request) (*http.Response, error) {
		_ = r.Body.Close()
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2}, nil
	})
	configured, err := NewServer(f.config)
	must(t, err)
	address, client := runServer(t, configured, f.clientTLS)
	response, err := client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
	must(t, err)
	_ = response.Body.Close()
	if response.StatusCode != 429 || pool.Stats() != (resourcebudget.StreamStats{Streams: 1}) {
		t.Fatal("rewrite bypass", response.StatusCode, pool.Stats())
	}
}
