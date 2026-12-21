package deployment

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/servicecall"
)

func TestMilestonePublisherScopeAndRetention(t *testing.T) {
	const issuer = "https://issuer.outgate.test"
	deadline := time.Now().Truncate(time.Second).Add(5 * time.Minute)
	lease := time.Now().Add(time.Second)
	publisher := servicecall.Peer{ServiceID: milestonePublisher, InstanceID: milestonePublisherInstance}
	grant := controlstate.GrantRecord{GrantID: "publisher-grant", GrantBinding: controlstate.GrantBinding{CredentialGeneration: 1}}
	readers := map[string]servicecall.CallerLimit{"demo": {PerSecond: 1, Burst: 1}}
	config := servicecall.Config{
		Revocations: &servicecall.RevocationConfig{
			Callers: readers,
			Authorize: func(context.Context, servicecall.Peer, controlstate.GrantRecord) (time.Time, error) {
				return time.Time{}, servicecall.ErrForbidden
			},
		},
	}
	bindMilestonePublisher(&config, milestoneJWT{Issuer: issuer, PublisherGrantID: grant.GrantID}, deadline,
		func(context.Context) (time.Time, error) { return lease, nil })
	if _, changed := readers[milestonePublisher]; changed {
		t.Fatal("publisher permission also changed the original credential readers")
	}
	if until, err := config.Revocations.Authorize(t.Context(), publisher, grant); err != nil || until != lease {
		t.Fatal("publisher could not read its revision", err)
	}
	authorizes := config.SessionRevocations.Authorize
	for _, item := range []controlstate.UserRevocation{
		{Kind: "sid", Issuer: issuer},
		{Kind: "jti", Issuer: issuer, RecipientService: "demo"},
	} {
		policy, err := authorizes(t.Context(), publisher, grant, item)
		if err != nil || !policy.SessionRevoke || policy.KeyRevoke || policy.RetainUntil != deadline.Add(30*time.Second) || policy.ValidUntil != lease {
			t.Fatal("incorrect bounded publisher policy", err)
		}
	}
	for _, item := range []controlstate.UserRevocation{
		{Kind: "sid", Issuer: "https://other.invalid"},
		{Kind: "jti", Issuer: issuer, RecipientService: "other"},
		{Kind: "issuer_key", Issuer: issuer},
	} {
		if _, err := authorizes(t.Context(), publisher, grant, item); !errors.Is(err, controlstate.ErrDenied) {
			t.Fatal("issuer publication exceeded its scope", err)
		}
	}
	wrong := grant
	wrong.GrantID = "another-grant"
	item := controlstate.UserRevocation{Kind: "sid", Issuer: issuer}
	if _, err := authorizes(t.Context(), publisher, wrong, item); !errors.Is(err, controlstate.ErrDenied) {
		t.Fatal("issuer publication accepted a different grant", err)
	}
}
