package deployment

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/servicecall"
)

func TestIssuerPlanLoadBindLifecycleAndSignedAssertion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "key", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	caPath := write(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	_, values := fixture(t)
	identity := obj(obj(values, "interservice"), "identity")
	identity["issuer"] = "https://issuer.example"
	identity["jwks_url"] = server.URL + "/jwks"
	doc := document(t, values)
	plan, err := PlanIssuer(doc, caPath)
	if err != nil {
		t.Fatal(err)
	}
	identity["issuer"] = "https://changed.example" // detached document and plan
	source, err := plan.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Shutdown(context.Background())
	if calls.Load() != 0 {
		t.Fatal("loading sources fetched JWKS")
	}
	base := gateway.Config{Service: servicecall.Config{AttributeHeaders: map[string]string{"tenant_id": "X-User-Tenant-ID"}}}
	var prior atomic.Int32
	base.Tunnel.AdditionalSecurity = func(context.Context) (time.Time, error) { prior.Add(1); return time.Now().Add(time.Second), nil }
	bound, err := source.Bind(base)
	if err != nil {
		t.Fatal(err)
	}
	if base.Service.Issuer != nil || base.Service.ManagedIssuer != nil || bound.Service.Issuer != nil || bound.Service.ManagedIssuer == nil || bound.KeyHealth != nil {
		t.Fatal("binding mutated caller or replaced independent security")
	}
	if _, err := bound.Tunnel.AdditionalSecurity(t.Context()); err == nil || prior.Load() != 0 {
		t.Fatal("unbootstrapped source was ready")
	}
	if err := source.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	until, err := bound.Tunnel.AdditionalSecurity(t.Context())
	if err != nil || until.After(time.Now().Add(time.Second)) || prior.Load() != 1 {
		t.Fatal("prior health gate not preserved", err)
	}
	now := time.Now()
	fields, _ := json.Marshal(map[string]any{"iss": "https://issuer.example", "aud": "reports-service", "sub": "user", "roles": []string{"reader"}, "sid": "sid-1", "jti": "jti-1", "act": map[string]string{"sub": "my-service"}, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "tenant_id": "tenant"})
	message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"outgate-delegation+jwt","kid":"key"}`)) + "." + base64.RawURLEncoding.EncodeToString(fields)
	digest := sha256.Sum256([]byte(message))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signed := message + "." + base64.RawURLEncoding.EncodeToString(sig)
	if _, err := bound.Service.ManagedIssuer.Verifier().Verify(signed, "my-service", "reports-service", time.Now()); err != nil {
		t.Fatal("configured managed issuer could not verify assertion", err)
	}
	if err := bound.Service.ManagedIssuer.Verifier().ReplaceKeys(delegation.KeySnapshot{Keys: map[string]*rsa.PublicKey{"key": &key.PublicKey}, LoadedAt: now, ValidUntil: now.Add(time.Minute)}); err == nil {
		t.Fatal("managed source override accepted")
	}
	if _, err := source.Bind(bound); !errors.Is(err, ErrProfile) {
		t.Fatal("issuer override accepted")
	}
	static := base
	static.Service.Issuer = source.Verifier()
	if _, err := source.Bind(static); !errors.Is(err, ErrProfile) {
		t.Fatal("existing static issuer overridden")
	}
	mismatch := base
	mismatch.Service.AttributeHeaders = nil
	if _, err := source.Bind(mismatch); !errors.Is(err, ErrProfile) {
		t.Fatal("attribute mapping drift accepted")
	}
	overlong := base
	overlong.Tunnel.AdditionalSecurity = func(context.Context) (time.Time, error) { return time.Now().Add(6 * time.Second), nil }
	wrong, err := source.Bind(overlong)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Tunnel.AdditionalSecurity(t.Context()); err == nil {
		t.Fatal("invalid prior lease capped into allow")
	}
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- source.Run(ctx) }()
	cancel()
	select {
	case <-result:
	case <-time.After(time.Second):
		t.Fatal("issuer loop not joined")
	}
	if _, err := bound.Service.ManagedIssuer.Verifier().Verify(signed, "my-service", "reports-service", time.Now()); err == nil {
		t.Fatal("shutdown did not fence borrowed verifier")
	}
	if _, err := bound.Tunnel.AdditionalSecurity(t.Context()); err == nil {
		t.Fatal("shutdown did not fence readiness")
	}
	if calls.Load() != 1 {
		t.Fatal("business verification triggered source fetches")
	}
}

func TestIssuerPlanRejectsUnsupportedProfilesAndSourceFailures(t *testing.T) {
	for field, value := range map[string]string{"max_token_lifetime": "120s", "jwks_cache_ttl": "30s", "unknown_kid_refresh_interval": "60s"} {
		t.Run(field, func(t *testing.T) {
			_, values := fixture(t)
			obj(obj(values, "interservice"), "identity")[field] = value
			if _, err := PlanIssuer(document(t, values), "explicit-ca.pem"); !errors.Is(err, ErrProfile) {
				t.Fatal("unsupported profile accepted", err)
			}
		})
	}
	doc, _ := fixture(t)
	if _, err := PlanIssuer(doc, ""); !errors.Is(err, ErrProfile) {
		t.Fatal("missing trust accepted")
	}
	plan, err := PlanIssuer(doc, "missing-explicit-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Load(t.Context()); !errors.Is(err, ErrSources) {
		t.Fatal("missing CA accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := plan.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
	if _, err := (&IssuerSources{}).Bind(gateway.Config{}); !errors.Is(err, ErrProfile) {
		t.Fatal("zero source accepted")
	}
}
