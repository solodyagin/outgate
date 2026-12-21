package deployment

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/servicecall"
)

func TestIssuerPublicationSourcesBindPairedEndpoints(t *testing.T) {
	root := t.TempDir()
	const issuer = "https://issuer.example"
	profiles := map[string]controlstate.IssuerPublicationProfile{issuer: {
		Epoch: [32]byte{1}, MinimumRevision: 1, MaxRetiredKeys: 8, SessionPublishers: []string{"publisher"},
	}}
	meta := controlstate.IssuerMetadataConfig{
		Path: filepath.Join(root, "checkpoint.db"), Epoch: [32]byte{2}, Files: map[string]string{issuer: filepath.Join(root, "metadata.json")},
	}
	if err := controlstate.InitializeIssuerMetadata(t.Context(), meta, profiles); err != nil {
		t.Fatal(err)
	}
	policy := controlstate.IssuerPublicationAuthorityConfig{Profiles: profiles, MaxActive: 1}
	invalid := policy
	invalid.Observe = func(context.Context, string) (controlstate.IssuerPublicationEvidence, error) {
		return controlstate.IssuerPublicationEvidence{}, nil
	}
	if _, err := OpenIssuerPublicationSources(t.Context(), meta, invalid); !errors.Is(err, ErrProfile) {
		t.Fatal("an alternate observation provider bypassed typed bootstrap", err)
	}
	source, err := OpenIssuerPublicationSources(t.Context(), meta, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := source.Close(); err != nil {
			t.Error(err)
		}
	})
	base := gateway.Config{Service: servicecall.Config{
		Revocations: &servicecall.RevocationConfig{Authorize: func(context.Context, servicecall.Peer, controlstate.GrantRecord) (time.Time, error) {
			return time.Time{}, servicecall.ErrForbidden
		}},
		SessionRevocations: &servicecall.SessionRevocationConfig{},
	}}
	bound, err := source.Bind(base)
	if err != nil {
		t.Fatal(err)
	}
	if bound.Service.Revocations.PublicationHealth == nil ||
		bound.Service.Revocations.PublicationHealth != bound.Service.SessionRevocations.Authority ||
		base.Service.Revocations.PublicationHealth != nil || base.Service.SessionRevocations.Authority != nil {
		t.Fatal("binding did not detach endpoints around one authority")
	}
	if _, err = bound.Service.SessionRevocations.Authority.HealthAll(t.Context()); !errors.Is(err, controlstate.ErrUnavailable) {
		t.Fatal("empty checkpoint granted issuer freshness", err)
	}
	if _, err = source.Bind(bound); !errors.Is(err, ErrProfile) {
		t.Fatal("binding overrode an existing authority", err)
	}
	if err = source.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = source.Bind(base); !errors.Is(err, ErrProfile) {
		t.Fatal("binding accepted a closed authority", err)
	}
}
