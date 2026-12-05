package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate/internal/config"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/tlsfiles"
)

// IssuerPlan maps only interservice.identity. Explicit JWKS CA is a trusted
// startup argument because the current YAML schema has no JWKS CA-file field.
// This projection never borrows service/Admin CA or implicit system roots.
type IssuerPlan struct {
	profile delegation.IssuerConfig
	caFile  string
	headers map[string]string
}

func (p *IssuerPlan) String() string   { return "outgate issuer plan (redacted)" }
func (p *IssuerPlan) GoString() string { return p.String() }

func PlanIssuer(doc *config.Document, jwksCAFile string) (*IssuerPlan, error) {
	if doc == nil || doc.Mode() != "production" || jwksCAFile == "" {
		return nil, ErrProfile
	}
	var input struct {
		Interservice struct {
			Headers  map[string]string `json:"trusted_attributes"`
			Identity struct {
				Issuer     string            `json:"issuer"`
				URL        string            `json:"jwks_url"`
				Algorithms []string          `json:"algorithms"`
				Type       string            `json:"typ"`
				Lifetime   string            `json:"max_token_lifetime"`
				Skew       string            `json:"clock_skew"`
				TTL        string            `json:"jwks_cache_ttl"`
				Unknown    string            `json:"unknown_kid_refresh_interval"`
				Claims     map[string]string `json:"claims"`
			} `json:"identity"`
		}
	}
	b, err := json.Marshal(doc.Values())
	if err != nil {
		return nil, ErrProfile
	}
	defer clear(b)
	if json.Unmarshal(b, &input) != nil {
		return nil, ErrProfile
	}
	identity := input.Interservice.Identity
	duration := func(s string, defaultValue time.Duration) (time.Duration, error) {
		if s == "" {
			return defaultValue, nil
		}
		return time.ParseDuration(s)
	}
	lifetime, err := duration(identity.Lifetime, 300*time.Second)
	if err != nil || lifetime != 300*time.Second {
		return nil, ErrProfile
	}
	skew, err := duration(identity.Skew, 30*time.Second)
	if err != nil || skew < 0 || skew > 30*time.Second {
		return nil, ErrProfile
	}
	ttl, err := duration(identity.TTL, 5*time.Minute)
	if err != nil || ttl <= 30*time.Second || ttl > 5*time.Minute {
		return nil, ErrProfile
	}
	unknown, err := duration(identity.Unknown, 30*time.Second)
	if err != nil || unknown != 30*time.Second {
		return nil, ErrProfile
	}
	if len(identity.Algorithms) != 1 || identity.Algorithms[0] != "RS256" || identity.Type != "outgate-delegation+jwt" {
		return nil, ErrProfile
	}
	attributes := maps.Clone(identity.Claims)
	for _, name := range []string{"user_id", "roles", "session_id"} {
		delete(attributes, name)
	}
	if len(attributes) != len(input.Interservice.Headers) {
		return nil, ErrProfile
	}
	for logical := range attributes {
		if input.Interservice.Headers[logical] == "" {
			return nil, ErrProfile
		}
	}
	interval := time.Minute
	if ttl <= interval {
		interval = 30 * time.Second
	}
	return &IssuerPlan{caFile: jwksCAFile, headers: maps.Clone(input.Interservice.Headers), profile: delegation.IssuerConfig{Issuer: identity.Issuer, Claims: delegation.ClaimMap{UserID: identity.Claims["user_id"], Roles: identity.Claims["roles"], SessionID: identity.Claims["session_id"], Attributes: attributes}, ClockSkew: skew, Interval: interval, JWKS: delegation.JWKSConfig{URL: identity.URL, TTL: ttl}}}, nil
}

// IssuerSources owns one SDK issuer/refresh budget. Bindings borrow it: run the
// source before readiness, then shut down runtime users and join them before
// disposing the source. Initial load/periodic refresh occur only in Run/Refresh.
type IssuerSources struct {
	issuer  *delegation.Issuer
	caUntil time.Time
	headers map[string]string
}

func (s *IssuerSources) String() string   { return "outgate issuer sources (redacted)" }
func (s *IssuerSources) GoString() string { return s.String() }

func (p *IssuerPlan) Load(ctx context.Context) (*IssuerSources, error) {
	if p == nil || ctx == nil {
		return nil, ErrProfile
	}
	roots, until, err := tlsfiles.LoadRoots(ctx, p.caFile)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.Join(ErrSources, ctx.Err())
		}
		return nil, ErrSources
	}
	profile := p.profile
	profile.JWKS.Roots = roots
	issuer, err := delegation.NewIssuer(profile)
	if err != nil {
		return nil, ErrProfile
	}
	return &IssuerSources{issuer: issuer, caUntil: until, headers: maps.Clone(p.headers)}, nil
}
func (s *IssuerSources) Run(ctx context.Context) error      { return s.issuer.Run(ctx) }
func (s *IssuerSources) Refresh(ctx context.Context) error  { return s.issuer.Refresh(ctx) }
func (s *IssuerSources) Shutdown(ctx context.Context) error { return s.issuer.Shutdown(ctx) }
func (s *IssuerSources) Verifier() *delegation.Verifier     { return s.issuer.Verifier() }

// Health is a <=5s key-availability gate; it cannot grant current policy,
// credential/user revocation or replay authority on its own.
func (s *IssuerSources) Health(ctx context.Context) (time.Time, error) {
	if s == nil || s.issuer == nil || ctx == nil {
		return time.Time{}, ErrSources
	}
	now := time.Now()
	if !now.Before(s.caUntil) {
		return time.Time{}, ErrSources
	}
	until, err := s.issuer.Health(ctx)
	if err != nil {
		return time.Time{}, ErrSources
	}
	if s.caUntil.Before(until) {
		until = s.caUntil
	}
	if bound := now.Add(5 * time.Second); bound.Before(until) {
		until = bound
	}
	if ctx.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, ErrSources
	}
	return until, nil
}

func (s *IssuerSources) Bind(base gateway.Config) (gateway.Config, error) {
	if s == nil || s.issuer == nil || base.Service.Issuer != nil || base.Service.ManagedIssuer != nil || !maps.Equal(base.Service.AttributeHeaders, s.headers) {
		return gateway.Config{}, ErrProfile
	}
	base.Service.ManagedIssuer = s.issuer
	prior := base.Tunnel.AdditionalSecurity
	base.Tunnel.AdditionalSecurity = func(ctx context.Context) (time.Time, error) {
		until, err := s.Health(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if prior != nil {
			other, err := prior(ctx)
			now := time.Now()
			if err != nil || !now.Before(other) || other.After(now.Add(5*time.Second)) {
				return time.Time{}, ErrSources
			}
			if other.Before(until) {
				until = other
			}
		}
		current, err := s.Health(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if current.Before(until) {
			until = current
		}
		if !time.Now().Before(until) {
			return time.Time{}, ErrSources
		}
		return until, nil
	}
	return base, nil
}
