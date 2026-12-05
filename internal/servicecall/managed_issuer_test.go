package servicecall

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

// Native caller mTLS plus both signing legs, with an actual pinned SDK issuer
// and production refresh gate. Policy/replay/dispatch are explicit test fixtures.
func TestManagedIssuerSignedIngressRotationAndCancellation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	var fetches atomic.Int32
	var rotate, block atomic.Bool
	stop := make(chan struct{})
	entered := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	jwks := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if block.Load() {
			entered <- struct{}{}
			select {
			case <-r.Context().Done():
			case <-stop:
			}
			canceled <- struct{}{}
			return
		}
		kid := "old"
		if rotate.Load() {
			kid = "test-key"
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": kid, "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	}))
	jwks.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	jwks.StartTLS()
	defer jwks.Close()
	defer close(stop)
	roots := x509.NewCertPool()
	roots.AddCert(jwks.Certificate())
	newSource := func() *delegation.Issuer {
		s, err := delegation.NewIssuer(delegation.IssuerConfig{Issuer: "https://issuer.test", Claims: delegation.ClaimMap{UserID: "sub", Roles: "roles", SessionID: "sid"}, JWKS: delegation.JWKSConfig{URL: jwks.URL, Roots: roots}})
		must(t, err)
		t.Cleanup(func() { must(t, s.Shutdown(context.Background())) })
		return s
	}
	source := newSource()
	cancelSource := newSource()
	started := time.Now()
	must(t, source.Refresh(t.Context()))
	must(t, cancelSource.Refresh(t.Context()))
	f := testFixture(t)
	f.config.ManagedIssuer = source
	conflict := f.config
	conflict.Issuer = source.Verifier()
	if _, err := NewServer(conflict); err == nil {
		t.Fatal("conflicting issuers accepted")
	}
	var authorized atomic.Int32
	f.config.Authorize = func(ctx context.Context, call Call) (time.Time, error) {
		if ctx.Err() != nil || !call.HasUser || call.User.SessionID != "session" {
			t.Error("missing verified identity")
		}
		authorized.Add(1)
		return time.Now().Add(time.Second), nil
	}
	customTransport(f, func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		_, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return nil, err
		}
		var fields []v1.Header
		for name, values := range r.Header {
			for _, value := range values {
				fields = append(fields, v1.Header{name, value})
			}
		}
		v, err := delivery.New(delivery.Config{Leg: httpsig.Gateway, JWT: source.Verifier()})
		if err != nil {
			return nil, err
		}
		verified, err := v.Verify(httpsig.Request{Method: r.Method, Scheme: "https", Authority: r.Host, RawURI: r.URL.RequestURI(), Headers: fields}, f.recipient, delivery.Binding{Caller: callerID, Target: targetID, GrantID: grantID, Instance: "target-1", Version: "v1", Prefix: "/api"}, time.Now())
		if err != nil {
			return nil, err
		}
		if _, ok := verified.Identity(); !ok {
			t.Error("outgoing leg lost identity")
		}
		f.calls.Add(1)
		if f.replay.count() != int(f.calls.Load()) {
			t.Error("dispatch preceded single replay commit")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})
	start := func(h2 bool, managed *delegation.Issuer) (string, *http.Client) {
		cfg := f.config
		cfg.ManagedIssuer = managed
		conf, err := NewServer(cfg)
		must(t, err)
		s := httptest.NewUnstartedServer(conf.Handler)
		s.TLS = conf.TLSConfig
		s.EnableHTTP2 = h2
		s.StartTLS()
		t.Cleanup(s.Close)
		tr := &http.Transport{TLSClientConfig: f.clientTLS, ForceAttemptHTTP2: h2}
		t.Cleanup(tr.CloseIdleConnections)
		return s.URL, &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	address, client := start(false, source)
	request := func(address string) *http.Request {
		r := signedRequest(t, address, publicURI, callerID, 0, f.call)
		signStreamUser(t, f, key, r, "session")
		return r
	}
	response, err := client.Do(request(address))
	must(t, err)
	_ = response.Body.Close()
	if response.StatusCode != 401 || fetches.Load() != 2 || f.replay.count() != 0 {
		t.Fatal("unknown kid bypassed shared gate")
	}
	timer := time.NewTimer(time.Until(started.Add(31 * time.Second)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	rotate.Store(true)
	bad := request(address)
	bad.Header.Set("X-User-Id", "tampered")
	response, err = client.Do(bad)
	must(t, err)
	_ = response.Body.Close()
	if response.StatusCode != 401 || fetches.Load() != 2 {
		t.Fatal("invalid HMAC triggered fetch")
	}
	for _, h2 := range []bool{false, true} {
		address, client := start(h2, source)
		response, err := client.Do(request(address))
		must(t, err)
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != 200 || h2 && response.ProtoMajor != 2 {
			t.Fatal("signed rotation failed", response.StatusCode, response.Proto)
		}
	}
	if fetches.Load() != 3 || f.replay.count() != 2 || authorized.Load() != 2 || f.calls.Load() != 2 {
		t.Fatal("rotation retried dispatch or skipped admission")
	}
	// Cancel an actual in-flight JWKS request through the caller admission context.
	block.Store(true)
	address, client = start(true, cancelSource)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	cancelRequest := request(address).WithContext(ctx)
	go func() {
		response, err := client.Do(cancelRequest)
		if response != nil {
			_ = response.Body.Close()
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("refresh not entered")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled caller succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("caller did not cancel")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("issuer fetch did not observe admission cancellation")
	}
	if fetches.Load() != 4 || f.replay.count() != 2 || authorized.Load() != 2 || f.calls.Load() != 2 {
		t.Fatal("canceled refresh reached replay/dispatch")
	}
}
