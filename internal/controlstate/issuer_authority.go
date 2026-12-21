package controlstate

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/solodyagin/outgate/internal/peeridentity"
)

// IssuerPublicationProfile is trusted installation policy. Epoch/revision floor
// must come from independently provisioned durable issuer authority, never JWKS
// cache state or the first observation. KeyPublishers must be a SessionPublishers
// subset. Skew defaults to the maximum30s; tightening requires a matching issuer
// verification profile. This configuration is detached and immutable.
type IssuerPublicationProfile struct {
	Epoch                            [32]byte
	MinimumRevision                  uint64
	SessionPublishers, KeyPublishers []string
	Skew                             time.Duration
	MaxRetiredKeys                   int // required1…1024; complete permanent retirement inventory
}

// IssuerRetiredKey attests durable permanent retirement/non-reuse, not absence
// from JWKS. The trusted metadata provider must preserve these records on restart.
type IssuerRetiredKey struct {
	KeyID     string
	RetiredAt time.Time
}

// IssuerPublicationEvidence is trusted adapter output, NOT a network document.
// Session/AssertionNotAfter bound ALL still-acceptable affected claims/sessions,
// including issuance already in flight. They must not be inferred from request
// TTL, arbitrary identifier text, a cache hit, or JWKS age. The source must attest
// durable retirement, metadata continuity and publisher ingestion health together.
// A fresh health read may renew ObservedAt/ValidUntil without changing Revision;
// semantic metadata changes MUST advance Revision. RetiredKeys is a complete set.
type IssuerPublicationEvidence struct {
	Epoch                                [32]byte
	Revision                             uint64
	ObservedAt, ValidUntil               time.Time
	SessionsNotAfter, AssertionsNotAfter time.Time
	RetiredKeys                          []IssuerRetiredKey
}

type IssuerPublicationAuthorityConfig struct {
	Profiles  map[string]IssuerPublicationProfile //1…32 exact issuers
	MaxActive int                                 //1…64 owned source calls, nonblocking; one call per issuer
	Timeout   time.Duration                       // default1s; only tightening allowed
	Observe   func(context.Context, string) (IssuerPublicationEvidence, error)
}

type issuerPublicationState struct {
	profile              IssuerPublicationProfile
	gate                 chan struct{}
	revision             uint64
	generation           uint64
	observed, clock      time.Time
	validUntil           time.Time
	sessions, assertions time.Time
	digest               [32]byte
	retired              map[string]time.Time
	available            bool
}

// IssuerPublicationAuthority verifies typed source evidence and configured scope.
// It starts no worker, owns no SQL or credentials and caches no permission past a
// source lease. A concrete authenticated/durable issuer adapter must supply Observe.
// Call Close to invalidate an old authority before replacing its configuration.
type IssuerPublicationAuthority struct {
	mu      sync.Mutex
	issuers map[string]*issuerPublicationState
	slots   chan struct{}
	observe func(context.Context, string) (IssuerPublicationEvidence, error)
	timeout time.Duration
	closed  bool
	now     func() time.Time
}

func NewIssuerPublicationAuthority(c IssuerPublicationAuthorityConfig) (*IssuerPublicationAuthority, error) {
	if len(c.Profiles) < 1 || len(c.Profiles) > 32 || c.MaxActive < 1 || c.MaxActive > 64 || c.Observe == nil {
		return nil, ErrConfig
	}
	if c.Timeout == 0 {
		c.Timeout = time.Second
	}
	if c.Timeout <= 0 || c.Timeout > time.Second {
		return nil, ErrConfig
	}
	a := &IssuerPublicationAuthority{issuers: make(map[string]*issuerPublicationState, len(c.Profiles)), slots: make(chan struct{}, c.MaxActive), observe: c.Observe, timeout: c.Timeout, now: func() time.Time { return time.Now().UTC() }}
	budget := 0
	for issuer, p := range c.Profiles {
		if !clean(issuer, 2048) || p.Epoch == [32]byte{} || p.MinimumRevision == 0 || p.MaxRetiredKeys < 1 || p.MaxRetiredKeys > 1024 || len(p.SessionPublishers) < 1 || len(p.SessionPublishers) > 256 || len(p.KeyPublishers) > 256 {
			return nil, ErrConfig
		}
		if p.Skew == 0 {
			p.Skew = 30 * time.Second
		}
		if p.Skew < time.Second || p.Skew > 30*time.Second || p.Skew%time.Second != 0 {
			return nil, ErrConfig
		}
		clone := func(ids []string) ([]string, error) {
			result := slices.Clone(ids)
			slices.Sort(result)
			for i, id := range result {
				if !identifier(id, 64) || i > 0 && id == result[i-1] {
					return nil, ErrConfig
				}
				budget += len(issuer) + len(id)
				if budget > maxSecurityDocument {
					return nil, ErrConfig
				}
			}
			return result, nil
		}
		var err error
		p.SessionPublishers, err = clone(p.SessionPublishers)
		if err != nil {
			return nil, err
		}
		p.KeyPublishers, err = clone(p.KeyPublishers)
		if err != nil {
			return nil, err
		}
		for _, id := range p.KeyPublishers {
			if !slices.Contains(p.SessionPublishers, id) {
				return nil, ErrConfig
			}
		}
		a.issuers[issuer] = &issuerPublicationState{profile: p, gate: make(chan struct{}, 1), retired: map[string]time.Time{}}
	}
	return a, nil
}

// Configured validates the installed immutable policy without calling the source.
func (a *IssuerPublicationAuthority) Configured() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.closed && a.observe != nil && len(a.issuers) > 0 && cap(a.slots) > 0 && a.timeout > 0
}

func evidenceTime(t time.Time) bool {
	return !t.IsZero() && t.Unix() > 0 && t.Unix() <= maxUserRevocationSecond
}

func normalizeIssuerEvidence(e IssuerPublicationEvidence, p IssuerPublicationProfile, now time.Time) (IssuerPublicationEvidence, bool) {
	if e.Epoch != p.Epoch || e.Revision < p.MinimumRevision || !evidenceTime(e.ObservedAt) ||
		!evidenceTime(e.ValidUntil) || e.ObservedAt.After(now) || !now.Before(e.ValidUntil) ||
		e.ValidUntil.After(e.ObservedAt.Add(5*time.Second)) || !evidenceTime(e.SessionsNotAfter) ||
		!evidenceTime(e.AssertionsNotAfter) || len(e.RetiredKeys) > p.MaxRetiredKeys {
		return IssuerPublicationEvidence{}, false
	}
	budget := 0
	for _, key := range e.RetiredKeys {
		budget += len(key.KeyID)
		if !clean(key.KeyID, 256) || !evidenceTime(key.RetiredAt) || key.RetiredAt.After(e.ObservedAt) || budget > maxSecurityDocument {
			return IssuerPublicationEvidence{}, false
		}
	}
	e.ObservedAt = e.ObservedAt.UTC()
	e.ValidUntil = e.ValidUntil.UTC()
	e.SessionsNotAfter = e.SessionsNotAfter.UTC()
	e.AssertionsNotAfter = e.AssertionsNotAfter.UTC()
	e.RetiredKeys = append([]IssuerRetiredKey{}, e.RetiredKeys...)
	for i := range e.RetiredKeys {
		e.RetiredKeys[i].RetiredAt = e.RetiredKeys[i].RetiredAt.UTC()
	}
	slices.SortFunc(e.RetiredKeys, func(x, y IssuerRetiredKey) int {
		if x.KeyID < y.KeyID {
			return -1
		}
		if x.KeyID > y.KeyID {
			return 1
		}
		return 0
	})
	for i := 1; i < len(e.RetiredKeys); i++ {
		if e.RetiredKeys[i-1].KeyID == e.RetiredKeys[i].KeyID {
			return IssuerPublicationEvidence{}, false
		}
	}
	return e, true
}

func (a *IssuerPublicationAuthority) fail(s *issuerPublicationState) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s.available = false
	// A later successful observation may recover health but must never revive an
	// outstanding policy lease. Generation exhaustion permanently closes authority.
	if s.generation == ^uint64(0) {
		a.closed = true
	} else {
		s.generation++
	}
}

func (a *IssuerPublicationAuthority) observation(ctx context.Context, issuer string) (IssuerPublicationEvidence, uint64, error) {
	if a == nil || a.observe == nil || ctx == nil {
		return IssuerPublicationEvidence{}, 0, ErrUnavailable
	}
	a.mu.Lock()
	s := a.issuers[issuer]
	closed := a.closed
	a.mu.Unlock()
	if closed || s == nil {
		return IssuerPublicationEvidence{}, 0, ErrUnavailable
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		return IssuerPublicationEvidence{}, 0, ErrUnavailable
	}
	// Avoid out-of-order concurrent reads of a single source. Busy calls do not
	// queue or spawn a replacement; the existing source owner retains its slot.
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	default:
		return IssuerPublicationEvidence{}, 0, ErrUnavailable
	}
	started := a.now()
	attempt, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	if attempt.Err() != nil {
		a.fail(s)
		return IssuerPublicationEvidence{}, 0, ErrUnavailable
	}
	e, err := a.observe(attempt, issuer)
	now := a.now()
	deadline, _ := attempt.Deadline()
	bad := func() (IssuerPublicationEvidence, uint64, error) {
		a.fail(s)
		return IssuerPublicationEvidence{}, 0, ErrUnavailable
	}
	if err != nil || attempt.Err() != nil || !now.Before(deadline) || now.Before(started) {
		return bad()
	}
	e, ok := normalizeIssuerEvidence(e, s.profile, now)
	if !ok {
		return bad()
	}
	retired := make(map[string]time.Time, len(e.RetiredKeys))
	for _, key := range e.RetiredKeys {
		retired[key.KeyID] = key.RetiredAt
	}
	// Hash bounded normalized semantic metadata only. Refreshing a health lease
	// alone must not require a fictitious issuer metadata revision increment.
	data, _ := json.Marshal(struct {
		Sessions, Assertions time.Time
		Keys                 []IssuerRetiredKey
	}{e.SessionsNotAfter, e.AssertionsNotAfter, e.RetiredKeys})
	digest := sha256.Sum256(data)
	a.mu.Lock()
	now = a.now()
	invalid := a.closed || now.Before(s.clock) || !now.Before(deadline) || !now.Before(e.ValidUntil) || e.Revision < s.revision || e.ObservedAt.Before(s.observed) || e.Revision == s.revision && s.revision != 0 && digest != s.digest || s.sessions.After(now) && e.SessionsNotAfter.Before(s.sessions) || s.assertions.After(now) && e.AssertionsNotAfter.Before(s.assertions)
	for id, at := range s.retired {
		if !retired[id].Equal(at) {
			invalid = true
		}
	}
	if invalid {
		a.mu.Unlock()
		return bad()
	}
	if e.Revision != s.revision || !s.available || e.ValidUntil.Before(s.validUntil) {
		if s.generation == ^uint64(0) {
			a.closed = true
			a.mu.Unlock()
			return bad()
		}
		s.generation++
	}
	s.revision = e.Revision
	s.digest = digest
	s.observed = e.ObservedAt
	s.clock = now
	s.validUntil = e.ValidUntil
	s.sessions = e.SessionsNotAfter
	s.assertions = e.AssertionsNotAfter
	s.retired = retired
	s.available = true
	generation := s.generation
	a.mu.Unlock()
	return e, generation, nil
}

// Authorize installs as UserPublisher's authority. Verified peer/grant and exact
// source principal fences are independently enforced by UserPublisher/Store.
func (a *IssuerPublicationAuthority) Authorize(ctx context.Context, peer peeridentity.Peer, grant GrantRecord, item UserRevocation) (PublisherPolicy, error) {
	if a == nil || a.observe == nil || ctx == nil {
		return PublisherPolicy{}, ErrUnavailable
	}
	a.mu.Lock()
	s := a.issuers[item.Issuer]
	closed := a.closed
	a.mu.Unlock()
	if closed {
		return PublisherPolicy{}, ErrUnavailable
	}
	if s == nil || !slices.Contains(s.profile.SessionPublishers, peer.ServiceID) || item.Kind == "issuer_key" && !slices.Contains(s.profile.KeyPublishers, peer.ServiceID) {
		return PublisherPolicy{}, ErrDenied
	}
	if peer.Certificate == nil || grant.ServiceID != peer.ServiceID || grant.InstanceID != peer.InstanceID {
		return PublisherPolicy{}, ErrDenied
	}
	e, generation, err := a.observation(ctx, item.Issuer)
	if err != nil {
		return PublisherPolicy{}, err
	}
	bound := e.AssertionsNotAfter
	if item.Kind != "jti" && e.SessionsNotAfter.After(bound) {
		bound = e.SessionsNotAfter
	}
	bound = bound.Add(s.profile.Skew)
	if !bound.Equal(bound.Truncate(time.Second)) {
		bound = bound.Truncate(time.Second).Add(time.Second)
	}
	if !evidenceTime(bound) {
		return PublisherPolicy{}, ErrUnavailable
	}
	until := e.ValidUntil
	for _, t := range []time.Time{grant.ExpiresAt, peer.Certificate.NotAfter} {
		if t.Before(until) {
			until = t
		}
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	_, retired := slices.BinarySearchFunc(e.RetiredKeys, item.Value, func(k IssuerRetiredKey, id string) int {
		if k.KeyID < id {
			return -1
		}
		if k.KeyID > id {
			return 1
		}
		return 0
	})
	policy := PublisherPolicy{ValidUntil: until, SessionRevoke: true, KeyRevoke: item.Kind == "issuer_key", RetainUntil: bound, PermanentKeyRetirement: retired}
	policy.current = func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		now := a.now()
		if a.closed || !s.available || s.generation != generation || now.Before(s.clock) || !now.Before(until) {
			return ErrUnavailable
		}
		return nil
	}
	if err := policy.current(); err != nil {
		return PublisherPolicy{}, err
	}
	return policy, nil
}

// Health observes every requested configured issuer. It never extends a cached
// timestamp into a new lease. A recipient-scoped GET supplies its trusted source
// issuer list, never an issuer selector from HTTP input.
func (a *IssuerPublicationAuthority) Health(ctx context.Context, issuers []string) (time.Time, error) {
	if a == nil || a.observe == nil || ctx == nil || len(issuers) < 1 || len(issuers) > 32 {
		return time.Time{}, ErrUnavailable
	}
	until := a.now().Add(5 * time.Second)
	type observed struct {
		issuer     string
		generation uint64
	}
	checks := make([]observed, 0, len(issuers))
	seen := make(map[string]bool, len(issuers))
	for _, issuer := range issuers {
		if seen[issuer] {
			return time.Time{}, ErrUnavailable
		}
		seen[issuer] = true
		e, generation, err := a.observation(ctx, issuer)
		if err != nil {
			return time.Time{}, ErrUnavailable
		}
		checks = append(checks, observed{issuer, generation})
		if e.ValidUntil.Before(until) {
			until = e.ValidUntil
		}
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if a.closed || ctx.Err() != nil || !now.Before(until) {
		return time.Time{}, ErrUnavailable
	}
	for _, check := range checks {
		s := a.issuers[check.issuer]
		if !s.available || s.generation != check.generation || now.Before(s.clock) || !now.Before(s.validUntil) {
			return time.Time{}, ErrUnavailable
		}
	}
	return until, nil
}

// HealthAll is a readiness dependency for all explicitly configured issuers.
func (a *IssuerPublicationAuthority) HealthAll(ctx context.Context) (time.Time, error) {
	if a == nil || a.observe == nil {
		return time.Time{}, ErrUnavailable
	}
	a.mu.Lock()
	issuers := make([]string, 0, len(a.issuers))
	for issuer := range a.issuers {
		issuers = append(issuers, issuer)
	}
	a.mu.Unlock()
	slices.Sort(issuers)
	return a.Health(ctx, issuers)
}

// Close invalidates outstanding policy leases; it does not pretend an ongoing
// source callback stopped. Caller/handler ownership must still join those calls.
func (a *IssuerPublicationAuthority) Close() {
	if a != nil {
		a.mu.Lock()
		a.closed = true
		a.mu.Unlock()
	}
}

// UserRevocationIssuers exposes only the detached configured recipient filter.
// It grants no read authority or freshness; UserRevocations checks durable fences.
func (s *Store) UserRevocationIssuers(service string) ([]string, error) {
	if s == nil {
		return nil, ErrUnavailable
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrUnavailable
	}
	if s.config.UserRevocations == nil || len(s.config.UserRevocations.Recipients[service]) == 0 {
		return nil, ErrDenied
	}
	return slices.Clone(s.config.UserRevocations.Recipients[service]), nil
}
