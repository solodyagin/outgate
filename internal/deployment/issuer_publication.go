package deployment

import (
	"context"

	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/gateway"
)

// IssuerPublicationSources owns issuer metadata checkpoints and their shared
// publication authority. Close it after joining both gateway endpoints and
// the runtime readiness owner.
type IssuerPublicationSources struct {
	metadata  *controlstate.IssuerMetadataSource
	authority *controlstate.IssuerPublicationAuthority
}

// OpenIssuerPublicationSources loads an existing checkpoint installation. The
// configured issuer process supplies observations through protected local
// files. Opening this source does not attest freshness or provision state.
func OpenIssuerPublicationSources(ctx context.Context, metadata controlstate.IssuerMetadataConfig, policy controlstate.IssuerPublicationAuthorityConfig) (*IssuerPublicationSources, error) {
	if policy.Observe != nil {
		return nil, ErrProfile
	}
	source, err := controlstate.OpenIssuerMetadataSource(ctx, metadata, policy.Profiles)
	if err != nil {
		return nil, err
	}
	policy.Observe = source.Observe
	authority, err := controlstate.NewIssuerPublicationAuthority(policy)
	if err != nil {
		_ = source.Close()
		return nil, err
	}
	return &IssuerPublicationSources{metadata: source, authority: authority}, nil
}

// Bind installs the same freshness and policy owner on session publication and
// filtered user reads. Listener policy, caller limits and stores are still
// supplied by their existing gateway runtime configuration.
func (s *IssuerPublicationSources) Bind(base gateway.Config) (gateway.Config, error) {
	post, get := base.Service.SessionRevocations, base.Service.Revocations
	if s == nil || !s.authority.Configured() || post == nil || post.Authorize != nil || post.Authority != nil ||
		get == nil || get.PublicationHealth != nil {
		return gateway.Config{}, ErrProfile
	}
	writeEndpoint, readEndpoint := *post, *get
	writeEndpoint.Authority = s.authority
	readEndpoint.PublicationHealth = s.authority
	base.Service.SessionRevocations, base.Service.Revocations = &writeEndpoint, &readEndpoint
	return base, nil
}

func (s *IssuerPublicationSources) Close() error {
	if s == nil {
		return nil
	}
	s.authority.Close()
	return s.metadata.Close()
}
