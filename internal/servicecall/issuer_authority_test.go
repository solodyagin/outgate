package servicecall

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
)

func installIssuerAuthority(t *testing.T, f *revocationFixture) (*controlstate.IssuerPublicationAuthority, *atomic.Bool) {
	t.Helper()
	healthy := &atomic.Bool{}
	healthy.Store(true)
	bound := time.Now().UTC().Truncate(time.Second).Add(20 * time.Minute)
	a, err := controlstate.NewIssuerPublicationAuthority(controlstate.IssuerPublicationAuthorityConfig{MaxActive: 4, Profiles: map[string]controlstate.IssuerPublicationProfile{revocationIssuer: {Epoch: [32]byte{7}, MinimumRevision: 3, SessionPublishers: []string{callerID}, KeyPublishers: []string{callerID}, MaxRetiredKeys: 8}}, Observe: func(ctx context.Context, issuer string) (controlstate.IssuerPublicationEvidence, error) {
		if !healthy.Load() || ctx.Err() != nil || issuer != revocationIssuer {
			return controlstate.IssuerPublicationEvidence{}, errors.New("private issuer dependency diagnostic")
		}
		now := time.Now().UTC()
		return controlstate.IssuerPublicationEvidence{Epoch: [32]byte{7}, Revision: 3, ObservedAt: now, ValidUntil: now.Add(4 * time.Second), SessionsNotAfter: bound, AssertionsNotAfter: bound, RetiredKeys: []controlstate.IssuerRetiredKey{{KeyID: "issuer-1", RetiredAt: bound.Add(-time.Hour)}}}, nil
	}})
	must(t, err)
	f.config.SessionRevocations.Authorize = nil
	f.config.SessionRevocations.Authority = a
	f.config.Revocations.PublicationHealth = a
	t.Cleanup(a.Close)
	return a, healthy
}

func TestIssuerAuthorityPOSTAndReadHealthThroughActualSDK(t *testing.T) {
	f := newPublicationFixture(t)
	a, healthy := installIssuerAuthority(t, f)
	address, client, _ := f.server(t, true)
	publisher := sdkPublisher(t, f, address)
	recipient, _ := syncRecipient(t, [32]byte{1})
	syncer := endpointSynchronizer(t, syncEndpointConfig(f, address, recipient))
	must(t, syncer.Sync(t.Context()))
	identity := syncIdentity()
	_, err := recipient.CheckUser(t.Context(), identity)
	must(t, err)
	doc := publicationDocument(t, f)
	doc.Kind = "issuer_key"
	doc.Value = identity.KeyID
	// Metadata bounds, not request TTL, determine minimum retention.
	short := doc
	short.ExpiresAt = short.ExpiresAt - 55*60
	_, err = publisher.Publish(t.Context(), publicationKey(t), short)
	sdkPublicationError(t, err, 400, "invalid_request")
	active := doc
	active.Value = "not-permanently-retired"
	_, err = publisher.Publish(t.Context(), publicationKey(t), active)
	sdkPublicationError(t, err, 400, "invalid_request")
	key := publicationKey(t)
	receipt, err := publisher.Publish(t.Context(), key, doc)
	must(t, err)
	must(t, syncer.Sync(t.Context()))
	if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
		t.Fatal("retired key did not reach recipient", err)
	}
	healthy.Store(false)
	_, err = publisher.Publish(t.Context(), key, doc)
	sdkPublicationError(t, err, 503, "unavailable")
	decodeRevocations(t, client, f.request(t, address, "scope=user"), 503)
	if err := syncer.Sync(t.Context()); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("failed issuer health refreshed recipient", err)
	}
	if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("stale publisher dependency remained usable", err)
	}
	if _, err := a.HealthAll(t.Context()); !errors.Is(err, controlstate.ErrUnavailable) {
		t.Fatal("failed publisher source remained ready", err)
	}
	healthy.Store(true)
	again, err := publisher.Publish(t.Context(), key, doc)
	must(t, err)
	if receipt != again {
		t.Fatal("health recovery changed original operation")
	}
	must(t, syncer.Sync(t.Context()))
	if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
		t.Fatal("fresh full recovery lost permanent revoke", err)
	}
}

func TestIssuerAuthorityRequiresConsistentExplicitEndpointHealth(t *testing.T) {
	f := newPublicationFixture(t)
	a, _ := installIssuerAuthority(t, f)
	f.config.SessionRevocations.Authorize = func(context.Context, Peer, controlstate.GrantRecord, controlstate.UserRevocation) (controlstate.PublisherPolicy, error) {
		return controlstate.PublisherPolicy{}, nil
	}
	if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
		t.Fatal("mixed authority override accepted", err)
	}
	f.config.SessionRevocations.Authorize = nil
	f.config.Revocations.PublicationHealth = nil
	if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
		t.Fatal("write authority enabled with unchecked GET health", err)
	}
	f.config.Revocations.PublicationHealth = a
	a.Close()
	if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
		t.Fatal("closed authority accepted", err)
	}
}
