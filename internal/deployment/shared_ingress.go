package deployment

import (
	"context"
	"slices"
	"time"

	"github.com/solodyagin/outgate/internal/config"
	"github.com/solodyagin/outgate/internal/gateway"
)

// SharedIngressInputs contains installation data supplied independently of YAML.
type SharedIngressInputs struct {
	State                StateIdentity
	Transport            TransportReservations
	TCPConnectionBytes   int64
	TunnelNames          []string
	SigningKeysNotAfter  time.Time
	OutgoingPublications []gateway.OutgoingPublication
}

// SharedIngressPlan composes the service mTLS and reverse QUIC ingress. It is
// consumed by a deployment that owns the other listeners and providers.
type SharedIngressPlan struct {
	document     *config.Document
	state        *SQLiteStatePlan
	transport    *QUICTransportPlan
	security     *SharedSecurityPlan
	tcpBytes     int64
	publications []gateway.OutgoingPublication
}

func (*SharedIngressPlan) String() string     { return "outgate shared ingress plan (redacted)" }
func (p *SharedIngressPlan) GoString() string { return p.String() }

func PlanSharedIngress(document *config.Document, input SharedIngressInputs) (*SharedIngressPlan, error) {
	state, err := PlanSQLiteState(document, input.State)
	if err != nil {
		return nil, err
	}
	transport, err := PlanQUICTransport(document, input.Transport)
	if err != nil {
		return nil, err
	}
	security, err := PlanSharedSecurity(document, input.SigningKeysNotAfter, input.TunnelNames)
	if err != nil {
		return nil, err
	}
	if len(input.OutgoingPublications) > 256 {
		return nil, ErrProfile
	}
	for _, feed := range input.OutgoingPublications {
		if !localAbsolutePath(feed.Directory) || !localAbsolutePath(feed.Checkpoint) {
			return nil, ErrProfile
		}
	}
	plan := &SharedIngressPlan{document: document, state: state, transport: transport, security: security,
		tcpBytes: input.TCPConnectionBytes, publications: slices.Clone(input.OutgoingPublications)}
	if _, err := plan.bind(gateway.Config{}); err != nil {
		return nil, err
	}
	return plan, nil
}

func (p *SharedIngressPlan) Addresses() (quic, service string, err error) {
	if p == nil {
		return "", "", ErrProfile
	}
	return p.transport.Addresses()
}

func (p *SharedIngressPlan) bind(base gateway.Config) (gateway.Config, error) {
	bound, err := p.transport.Bind(base)
	if err != nil {
		return gateway.Config{}, err
	}
	bound, err = BindRequestResources(p.document, bound)
	if err != nil {
		return gateway.Config{}, err
	}
	bound, err = BindStreamResources(p.document, bound)
	if err != nil {
		return gateway.Config{}, err
	}
	bound, err = BindHTTPPolicy(p.document, bound)
	if err != nil {
		return gateway.Config{}, err
	}
	bound, err = BindSharedResources(p.document, bound, p.tcpBytes)
	if err != nil {
		return gateway.Config{}, err
	}
	bound, err = p.state.Bind(bound)
	if err != nil {
		return gateway.Config{}, err
	}
	if bound.OutgoingPublications != nil {
		return gateway.Config{}, ErrProfile
	}
	bound.OutgoingPublications = slices.Clone(p.publications)
	return bound, nil
}

// Open loads protected sources and opens provisioned stores without binding
// sockets. The caller supplies any separately managed authorities in base and
// must shut down the returned runtime before closing the returned sources.
func (p *SharedIngressPlan) Open(ctx context.Context, base gateway.Config) (*gateway.Runtime, *SharedSources, error) {
	if p == nil || p.security == nil || ctx == nil {
		return nil, nil, ErrProfile
	}
	bound, err := p.bind(base)
	if err != nil {
		return nil, nil, err
	}
	sources, err := p.security.Load(ctx)
	if err != nil {
		return nil, nil, err
	}
	bound, err = sources.Bind(bound)
	if err == nil {
		var runtime *gateway.Runtime
		runtime, err = gateway.OpenSQLiteRuntime(ctx, bound)
		if err == nil {
			return runtime, sources, nil
		}
	}
	_ = sources.Close()
	return nil, nil, err
}
