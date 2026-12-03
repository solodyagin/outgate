package controlstate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/solodyagin/outgate/internal/peeridentity"
)

func issuerAuthorityFixture(t *testing.T) (*IssuerPublicationAuthority, *IssuerPublicationEvidence, *publisherFixture) {
	t.Helper()
	f := newPublisherFixture(t)
	now := time.Now().UTC()
	e := &IssuerPublicationEvidence{Epoch: [32]byte{7}, Revision: 10, ObservedAt: now, ValidUntil: now.Add(4 * time.Second), SessionsNotAfter: now.Add(10 * time.Minute), AssertionsNotAfter: now.Add(5 * time.Minute), RetiredKeys: []IssuerRetiredKey{{KeyID: "retired-1", RetiredAt: now.Add(-time.Hour)}}}
	a, err := NewIssuerPublicationAuthority(IssuerPublicationAuthorityConfig{MaxActive: 4, Profiles: map[string]IssuerPublicationProfile{issuerA: {Epoch: e.Epoch, MinimumRevision: 10, SessionPublishers: []string{"reports"}, KeyPublishers: []string{"reports"}, MaxRetiredKeys: 4}}, Observe: func(context.Context, string) (IssuerPublicationEvidence, error) { return *e, nil }})
	must(t, err)
	f.p.config.Authorize = a.Authorize
	return a, e, f
}
func issuerPeer(t *testing.T, f *publisherFixture) peeridentity.Peer {
	t.Helper()
	p, ok := peeridentity.Read(f.state, "test.example", time.Now())
	if !ok {
		t.Fatal("bad fixture peer")
	}
	return p
}
func TestIssuerAuthorityConfiguredScopeRetentionAndPermanentRetirement(t *testing.T) {
	a, e, f := issuerAuthorityFixture(t)
	grant, err := f.s.GrantForPeer(t.Context(), f.grant, GrantPeer{ServiceID: "reports", InstanceID: "reports-1", SPKI: fmtDigest(issuerPeer(t, f).SPKI), CertificateSerial: "47"})
	must(t, err)
	policy, err := a.Authorize(t.Context(), issuerPeer(t, f), grant, f.command.Item)
	must(t, err)
	want := e.SessionsNotAfter.Add(30 * time.Second)
	if !want.Equal(want.Truncate(time.Second)) {
		want = want.Truncate(time.Second).Add(time.Second)
	}
	if !policy.RetainUntil.Equal(want) || policy.current == nil {
		t.Fatal("retention not derived from independent issuer bounds")
	}
	item := f.command.Item
	item.Kind = "jti"
	item.RecipientService = "reports"
	jti, err := a.Authorize(t.Context(), issuerPeer(t, f), grant, item)
	must(t, err)
	if !jti.RetainUntil.Before(policy.RetainUntil) {
		t.Fatal("assertion retention ignored kind")
	}
	item.Kind = "issuer_key"
	item.RecipientService = ""
	item.Value = "retired-1"
	key, err := a.Authorize(t.Context(), issuerPeer(t, f), grant, item)
	must(t, err)
	if !key.PermanentKeyRetirement || !key.KeyRevoke {
		t.Fatal("permanent key proof lost")
	}
	item.Value = "still-active"
	key, err = a.Authorize(t.Context(), issuerPeer(t, f), grant, item)
	must(t, err)
	if key.PermanentKeyRetirement {
		t.Fatal("JWKS/unknown key treated as retirement")
	}
	f.command.Item.ExpiresAt = policy.RetainUntil.Add(-time.Second)
	if _, err := f.publish(t); !errors.Is(err, ErrConfig) {
		t.Fatal("request TTL replaced issuer retention", err)
	}
	f.command.Item.ExpiresAt = policy.RetainUntil
	_, err = f.publish(t)
	must(t, err)
	a.Close()
	if err := policy.current(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed authority lease remained live")
	}
	if _, err := f.publish(t); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed authority allowed committed retry", err)
	}
}

func TestIssuerAuthorityEvidenceFailureInvalidatesExistingLeases(t *testing.T) {
	for _, fault := range []string{"epoch", "revision", "same-revision-change", "observed-future", "expired", "overlong", "unknown-session-bound", "retirement-drop", "retirement-change", "retirement-future", "duplicate", "capacity", "shrink-live-bound"} {
		t.Run(fault, func(t *testing.T) {
			a, e, f := issuerAuthorityFixture(t)
			_, err := f.publish(t)
			must(t, err)
			before := e.Revision
			switch fault {
			case "epoch":
				e.Epoch = [32]byte{8}
			case "revision":
				e.Revision--
			case "same-revision-change":
				e.SessionsNotAfter = e.SessionsNotAfter.Add(time.Hour)
			case "observed-future":
				e.ObservedAt = time.Now().Add(time.Hour)
			case "expired":
				e.ValidUntil = time.Now().Add(-time.Second)
			case "overlong":
				e.ValidUntil = e.ObservedAt.Add(6 * time.Second)
			case "unknown-session-bound":
				e.SessionsNotAfter = time.Time{}
			case "retirement-drop":
				e.Revision++
				e.RetiredKeys = nil
			case "retirement-change":
				e.Revision++
				e.RetiredKeys[0].RetiredAt = e.RetiredKeys[0].RetiredAt.Add(-time.Minute)
			case "retirement-future":
				e.Revision++
				e.RetiredKeys[0].RetiredAt = time.Now().Add(time.Hour)
			case "duplicate":
				e.RetiredKeys = append(e.RetiredKeys, e.RetiredKeys[0])
			case "capacity":
				for range 5 {
					e.RetiredKeys = append(e.RetiredKeys, IssuerRetiredKey{KeyID: "more", RetiredAt: e.ObservedAt})
				}
			case "shrink-live-bound":
				e.Revision++
				e.SessionsNotAfter = e.SessionsNotAfter.Add(-time.Minute)
			}
			if _, err := f.publish(t); !errors.Is(err, ErrUnavailable) {
				t.Fatal("committed retry bypassed evidence", fault, err, before)
			}
			if _, err := a.HealthAll(t.Context()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("bad source reported ready", err)
			}
			assertRevision(t, f.s, 3)
		})
	}
}

func TestIssuerAuthorityRefreshDoesNotExtendPreviouslyIssuedPolicy(t *testing.T) {
	a, e, f := issuerAuthorityFixture(t)
	peer := issuerPeer(t, f)
	grant, err := f.s.GrantForPeer(t.Context(), f.grant, GrantPeer{ServiceID: "reports", InstanceID: "reports-1", SPKI: fmtDigest(peer.SPKI), CertificateSerial: "47"})
	must(t, err)
	policy, err := a.Authorize(t.Context(), peer, grant, f.command.Item)
	must(t, err)
	original := policy.ValidUntil
	// Health re-attestation without metadata changes keeps the metadata revision.
	e.ObservedAt = time.Now().UTC()
	e.ValidUntil = e.ObservedAt.Add(5 * time.Second)
	_, err = a.HealthAll(t.Context())
	must(t, err)
	a.now = func() time.Time { return original }
	if err := policy.current(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("refresh extended a previous lease")
	}
}

func TestIssuerAuthorityDetachedScopeAndInvalidConfiguration(t *testing.T) {
	base := IssuerPublicationAuthorityConfig{MaxActive: 1, Profiles: map[string]IssuerPublicationProfile{issuerA: {Epoch: [32]byte{1}, MinimumRevision: 1, SessionPublishers: []string{"reports"}, MaxRetiredKeys: 1}}, Observe: func(context.Context, string) (IssuerPublicationEvidence, error) {
		t.Fatal("unauthorized scope reached provider")
		return IssuerPublicationEvidence{}, nil
	}}
	a, err := NewIssuerPublicationAuthority(base)
	must(t, err)
	base.Profiles[issuerA].SessionPublishers[0] = "changed"
	if !strings.Contains(a.issuers[issuerA].profile.SessionPublishers[0], "reports") {
		t.Fatal("borrowed caller policy")
	}
	for _, c := range []IssuerPublicationAuthorityConfig{{}, {MaxActive: 1, Profiles: base.Profiles}, {MaxActive: 65, Profiles: base.Profiles, Observe: base.Observe}, {MaxActive: 1, Profiles: base.Profiles, Observe: base.Observe, Timeout: 2 * time.Second}} {
		if _, err := NewIssuerPublicationAuthority(c); !errors.Is(err, ErrConfig) {
			t.Fatal("invalid authority accepted", err)
		}
	}
	if _, err := a.Authorize(t.Context(), peeridentity.Peer{ServiceID: "foreign"}, GrantRecord{}, UserRevocation{Issuer: issuerA}); !errors.Is(err, ErrDenied) {
		t.Fatal("publisher scope bypass", err)
	}
}

func TestIssuerAuthorityBlockedSourceRetainsCapacity(t *testing.T) {
	a, _, f := issuerAuthorityFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	a.slots = make(chan struct{}, 1)
	a.observe = func(ctx context.Context, _ string) (IssuerPublicationEvidence, error) {
		close(entered)
		<-release
		return IssuerPublicationEvidence{}, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := a.HealthAll(ctx); done <- err }()
	<-entered
	if _, err := a.HealthAll(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("observer saturation admitted replacement")
	}
	<-ctx.Done()
	select {
	case <-done:
		t.Fatal("cancellation released live source callback")
	default:
	}
	if len(a.slots) != 1 {
		t.Fatal("lost callback owner")
	}
	a.Close()
	release <- struct{}{}
	if err := <-done; !errors.Is(err, ErrUnavailable) {
		t.Fatal("late source revived health", err)
	}
	if _, err := f.publish(t); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed source admitted mutation", err)
	}
}

func TestIssuerAuthorityGenerationFenceBeforeTransactionDedup(t *testing.T) {
	for _, retry := range []bool{false, true} {
		for _, change := range []string{"close", "revision", "shorter-lease"} {
			t.Run(change+map[bool]string{false: "-new", true: "-retry"}[retry], func(t *testing.T) {
				a, e, f := issuerAuthorityFixture(t)
				expected := uint64(2)
				if retry {
					_, err := f.publish(t)
					must(t, err)
					expected = 3
				}
				owner := make(chan *connection, 1)
				f.p.config.Authorize = func(ctx context.Context, p peeridentity.Peer, g GrantRecord, item UserRevocation) (PublisherPolicy, error) {
					policy, err := a.Authorize(ctx, p, g, item)
					if err != nil {
						return policy, err
					}
					conn, err := f.s.connection(ctx)
					if err != nil {
						return PublisherPolicy{}, err
					}
					owner <- conn
					return policy, nil
				}
				waits := f.s.db.Stats().WaitCount
				done := make(chan error, 1)
				go func() { _, err := f.publish(t); done <- err }()
				conn := <-owner
				deadline := time.Now().Add(2 * time.Second)
				for f.s.db.Stats().WaitCount <= waits && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if f.s.db.Stats().WaitCount <= waits {
					conn.Close()
					t.Fatal("publisher did not reach transaction owner wait")
				}
				if change == "close" {
					a.Close()
				} else {
					if change == "revision" {
						e.Revision++
						e.SessionsNotAfter = e.SessionsNotAfter.Add(time.Minute)
					} else {
						e.ValidUntil = e.ValidUntil.Add(-time.Second)
					}
					_, err := a.HealthAll(t.Context())
					must(t, err)
				}
				must(t, conn.Close())
				if err := <-done; !errors.Is(err, ErrUnavailable) {
					t.Fatal("queued transaction bypassed newer authority fence", err)
				}
				assertRevision(t, f.s, expected)
			})
		}
	}
}

func TestIssuerAuthorityRejectsAmbiguousProfilesAndUnprivilegedKeys(t *testing.T) {
	valid := IssuerPublicationProfile{Epoch: [32]byte{1}, MinimumRevision: 1, SessionPublishers: []string{"reports"}, MaxRetiredKeys: 1}
	for _, modify := range []func(*IssuerPublicationProfile){
		func(p *IssuerPublicationProfile) { p.Epoch = [32]byte{} }, func(p *IssuerPublicationProfile) { p.MinimumRevision = 0 }, func(p *IssuerPublicationProfile) { p.SessionPublishers = nil }, func(p *IssuerPublicationProfile) { p.SessionPublishers = []string{"reports", "reports"} }, func(p *IssuerPublicationProfile) { p.KeyPublishers = []string{"foreign"} }, func(p *IssuerPublicationProfile) { p.Skew = 31 * time.Second }, func(p *IssuerPublicationProfile) { p.Skew = time.Millisecond }, func(p *IssuerPublicationProfile) { p.MaxRetiredKeys = 1025 },
	} {
		profile := valid
		modify(&profile)
		_, err := NewIssuerPublicationAuthority(IssuerPublicationAuthorityConfig{MaxActive: 1, Profiles: map[string]IssuerPublicationProfile{issuerA: profile}, Observe: func(context.Context, string) (IssuerPublicationEvidence, error) {
			t.Fatal("constructor observed source")
			return IssuerPublicationEvidence{}, nil
		}})
		if !errors.Is(err, ErrConfig) {
			t.Fatal("ambiguous issuer profile accepted", err)
		}
	}
	var calls int
	a, err := NewIssuerPublicationAuthority(IssuerPublicationAuthorityConfig{MaxActive: 1, Profiles: map[string]IssuerPublicationProfile{issuerA: valid}, Observe: func(context.Context, string) (IssuerPublicationEvidence, error) {
		calls++
		return IssuerPublicationEvidence{}, nil
	}})
	must(t, err)
	if _, err := a.Authorize(t.Context(), peeridentity.Peer{ServiceID: "reports"}, GrantRecord{}, UserRevocation{Kind: "issuer_key", Issuer: issuerA}); !errors.Is(err, ErrDenied) || calls != 0 {
		t.Fatal("service scope implied key retirement permission", err)
	}
}
