// Package gateway composes signed service ingress with the owned tunnel transports.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/peeridentity"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/resourcebudget"
	"github.com/solodyagin/outgate/internal/servicecall"
	"github.com/solodyagin/outgate/internal/transport/quictunnel"
)

var ErrClosed = errors.New("outgate: gateway runtime stopped or not serving")

type Config struct {
	// Resources optionally shares connection/per-IP/charged-byte reservations across
	// both ingress listeners. TCPConnectionBytes must be explicitly supplied.
	Resources          *resourcebudget.Budget
	TCPConnectionBytes int64
	Tunnel             quictunnel.SQLiteRuntimeConfig
	TunnelLimits       quictunnel.RuntimeLimits
	EnableWSS          bool // serve WSS upgrades at /tunnel on service mTLS
	// TLS identity, stores, routes, resolution and admission callbacks are owned
	// by this runtime and must be unset in Service/State. Other service settings
	// retain the signed listener semantics, including post-commit revalidation.
	Service         servicecall.Config
	State           servicecall.StateConfig
	RecipientKeyIDs map[string]string // configured recipient service -> active gateway signing key ID
	Connections     servicecall.ConnectionLimits
	MaxRequests     int // bounds active HTTP handlers and external Ready probes
	// KeyHealth checks authoritative accepted-key source freshness, not merely
	// presence of a cached key. Successful assertions expire within five seconds.
	// All external callbacks must honor their context.
	KeyHealth func(context.Context) (time.Time, error)
	// OutgoingPublications enables periodic export to explicitly provisioned
	// service-template authority feeds. A nil slice starts no publishers.
	OutgoingPublications []OutgoingPublication
}

// Runtime owns both ingress listeners and one pair of provisioned stores.
// Shutdown must be called even after Serve fails. GracefulShutdown coordinates
// HTTP completion, QUIC reconnect and WSS drain. Shutdown forces immediate cancellation.
// It does not initialize or repair state.
type Runtime struct {
	mu                             sync.Mutex
	tunnel                         tunnelOwner
	server                         *http.Server
	handler                        http.Handler
	wss                            http.Handler
	connectionLimits               servicecall.ConnectionLimits
	maxRequests, active            int
	started, httpServing, stopping bool
	listener                       net.Listener
	packet                         net.PacketConn
	cancel                         context.CancelFunc
	handlers                       sync.WaitGroup
	serveDone, closed              chan struct{}
	stopOnce                       sync.Once
	forceOnce                      sync.Once
	force                          chan struct{}
	closeErr                       error
	routes                         *registry.Registry
	publicResolve                  func(context.Context, registry.Decision, string, string) (http.RoundTripper, error)
	activateProvisioned            func(context.Context, string, string) error
	outgoing                       *outgoingPublicationSource
	publications                   []OutgoingPublication
	stopPublications               context.CancelFunc
}

type tunnelOwner interface {
	Serve(net.PacketConn) error
	Ready(context.Context) error
	Stop()
	BeginDrain(time.Time) <-chan struct{}
	Shutdown(context.Context) error
}

func OpenSQLiteRuntime(ctx context.Context, config Config) (*Runtime, error) {
	if config.Connections.Shared != nil || config.TunnelLimits.Shared != nil || config.Connections.ConnectionBytes != 0 || config.Resources == nil && config.TCPConnectionBytes != 0 || config.Resources != nil && (config.TCPConnectionBytes > 1<<30 || !config.Resources.CanFit(config.TCPConnectionBytes)) {
		return nil, servicecall.ErrConfig
	}
	config.Connections.Shared = config.Resources
	if config.Resources != nil {
		config.Connections.ConnectionBytes = config.TCPConnectionBytes
		config.TunnelLimits.Shared = config.Resources
	}
	s := config.Service
	if config.MaxRequests < 1 || config.MaxRequests > 1000000 || config.KeyHealth == nil ||
		config.Connections.MaxConnections < 1 || config.Connections.ConnectionsPerIP < 1 || config.Connections.ConnectionsPerIP > config.Connections.MaxConnections ||
		len(s.Certificate.Certificate) != 0 || s.Certificate.PrivateKey != nil || s.ClientRoots != nil || s.TrustDomain != "" ||
		s.Routes != nil || s.Replay != nil || s.ReplayNamespace != "" || s.Resolve != nil || s.Authenticate != nil || s.Authorize != nil || s.Revalidate != nil || s.RenewSecurity != nil || config.State.Store != nil || s.CredentialRevocations != nil && s.CredentialRevocations.Store != nil || s.Revocations != nil && s.Revocations.Store != nil || s.SessionRevocations != nil && s.SessionRevocations.Store != nil {
		return nil, servicecall.ErrConfig
	}
	active, err := activeRecipientKeys(config)
	if err != nil {
		return nil, err
	}
	var publicationHealth *controlstate.IssuerPublicationAuthority
	if s.Revocations != nil {
		publicationHealth = s.Revocations.PublicationHealth
	}
	if s.SessionRevocations != nil && s.SessionRevocations.Authority != nil {
		if s.Revocations != nil && publicationHealth != s.SessionRevocations.Authority {
			return nil, servicecall.ErrConfig
		}
		publicationHealth = s.SessionRevocations.Authority
	}
	prior := config.Tunnel.AdditionalSecurity
	config.Tunnel.AdditionalSecurity = func(ctx context.Context) (time.Time, error) {
		deadline, err := fresh(ctx, config.KeyHealth)
		if err != nil {
			return time.Time{}, err
		}
		if publicationHealth != nil {
			issuerUntil, err := fresh(ctx, publicationHealth.HealthAll)
			if err != nil {
				return time.Time{}, err
			}
			if issuerUntil.Before(deadline) {
				deadline = issuerUntil
			}
		}
		if prior != nil {
			other, err := fresh(ctx, prior)
			if err != nil {
				return time.Time{}, err
			}
			if other.Before(deadline) {
				deadline = other
			}
		}
		return deadline, nil
	}
	outgoing := &outgoingPublicationSource{
		keys: config.State.Keys, health: config.Tunnel.AdditionalSecurity,
		authorities: slices.Clone(s.AllowedAuthorities), callers: maps.Clone(config.State.Callers),
		delegated: (config.State.CheckUser != nil || config.State.CheckStoredUser) && (s.Issuer != nil || s.ManagedIssuer != nil),
	}
	if !outgoing.validPublications(ctx, config.OutgoingPublications, config.Tunnel.Control.Epoch, config.Tunnel.Replay.Epoch) {
		return nil, ErrOutgoingPublication
	}
	tunnel, err := quictunnel.OpenSQLiteRuntime(ctx, config.Tunnel, config.TunnelLimits)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Runtime, error) { _ = tunnel.Shutdown(context.Background()); return nil, err }
	// Detach the DER chain as well as the CA pool; key material remains read-only.
	s.Certificate = tls.Certificate{PrivateKey: config.Tunnel.Certificate.PrivateKey}
	s.Certificate.Certificate = make([][]byte, len(config.Tunnel.Certificate.Certificate))
	for i, der := range config.Tunnel.Certificate.Certificate {
		s.Certificate.Certificate[i] = append([]byte(nil), der...)
	}
	s.Certificate.Leaf, err = x509.ParseCertificate(s.Certificate.Certificate[0])
	if err != nil {
		return fail(err)
	}
	s.ClientRoots = config.Tunnel.ClientRoots.Clone()
	s.TrustDomain = config.Tunnel.Admission.TrustDomain
	s.Routes, s.Replay, s.ReplayNamespace = tunnel.Routes(), tunnel.ReplayStore(), config.Tunnel.Replay.Namespace
	config.State.Store = tunnel.ControlStore()
	s, err = bindRevocationStore(s, tunnel.ControlStore())
	if err != nil {
		return fail(err)
	}
	s, err = bindRecipientAdmission(s, config.State, routeResolver(tunnel.Resolve), active)
	if err != nil {
		return fail(err)
	}
	s = withRenewalHealth(s, config.Tunnel.AdditionalSecurity)
	server, err := servicecall.NewServer(s)
	if err != nil {
		return fail(err)
	}
	server.TLSConfig.MaxVersion = server.TLSConfig.MinVersion
	server.TLSConfig.SessionTicketsDisabled = true
	runtime := newRuntime(tunnel, server, config.Connections, config.MaxRequests)
	if config.EnableWSS {
		runtime.wss = http.HandlerFunc(tunnel.ServeWSS)
	}
	runtime.routes = tunnel.Routes()
	runtime.activateProvisioned = tunnel.ActivateProvisioned
	runtime.publicResolve = publicResolver(tunnel.ControlStore(), func(session *registry.Session) (publicTransport, error) {
		bound, err := tunnel.Resolve(session)
		if err != nil {
			return nil, err
		}
		return bound, nil
	})
	outgoing.store, outgoing.routes = tunnel.ControlStore(), runtime.routes
	runtime.outgoing = outgoing
	runtime.publications = slices.Clone(config.OutgoingPublications)
	return runtime, nil
}

func withRenewalHealth(config servicecall.Config, security func(context.Context) (time.Time, error)) servicecall.Config {
	if config.Renewal == nil {
		return config
	}
	renew, replay := config.RenewSecurity, config.Replay
	config.RenewSecurity = func(ctx context.Context, call servicecall.Call, key delivery.Key, route registry.Decision, recipient servicecall.Recipient) (time.Time, error) {
		if err := replay.Ready(ctx); err != nil {
			return time.Time{}, err
		}
		until, err := renew(ctx, call, key, route, recipient)
		if err != nil {
			return time.Time{}, err
		}
		freshUntil, err := fresh(ctx, security)
		if err != nil {
			return time.Time{}, err
		}
		if freshUntil.Before(until) {
			until = freshUntil
		}
		return until, nil
	}
	return config
}

func fresh(ctx context.Context, source func(context.Context) (time.Time, error)) (time.Time, error) {
	deadline, err := source(ctx)
	now := time.Now()
	if err != nil {
		return time.Time{}, err
	}
	if ctx.Err() != nil || !deadline.After(now) || deadline.After(now.Add(5*time.Second)) {
		return time.Time{}, ErrClosed
	}
	return deadline, nil
}

func routeResolver(resolve func(*registry.Session) (quictunnel.RouteSession, error)) func(context.Context, registry.Decision) (servicecall.Recipient, error) {
	return func(ctx context.Context, route registry.Decision) (servicecall.Recipient, error) {
		if err := ctx.Err(); err != nil {
			return servicecall.Recipient{}, err
		}
		bound, err := resolve(route.Session)
		if err != nil {
			return servicecall.Recipient{}, err
		}
		if bound == nil || bound.Handle() != route.Session {
			return servicecall.Recipient{}, ErrClosed
		}
		return servicecall.Recipient{Transport: bound}, nil
	}
}

func activeRecipientKeys(config Config) (map[string]string, error) {
	if len(config.RecipientKeyIDs) == 0 || len(config.RecipientKeyIDs) > 256 {
		return nil, servicecall.ErrConfig
	}
	for service, id := range config.RecipientKeyIDs {
		if !peeridentity.ValidID(service, 64) || !peeridentity.ValidID(id, 128) {
			return nil, servicecall.ErrConfig
		}
		if _, known := config.Tunnel.Registry.Services[service]; !known {
			return nil, servicecall.ErrConfig
		}
	}
	return maps.Clone(config.RecipientKeyIDs), nil
}

func bindRecipientAdmission(config servicecall.Config, state servicecall.StateConfig, resolve func(context.Context, registry.Decision) (servicecall.Recipient, error), active map[string]string) (servicecall.Config, error) {
	config.Resolve = recipientResolver(resolve, active, state.Keys)
	return servicecall.BindStateAdmission(config, state)
}

// Select the configured recipient key before durable admission verifies the same
// ID/bytes/revocation and caps its lifetime. The HTTP caller never supplies an
// active recipient ID. Revalidation later checks this same key without reselect.
func recipientResolver(resolve func(context.Context, registry.Decision) (servicecall.Recipient, error), active map[string]string, keys func(context.Context, string, string, string) (servicecall.AcceptedKey, error)) func(context.Context, registry.Decision) (servicecall.Recipient, error) {
	return func(ctx context.Context, route registry.Decision) (servicecall.Recipient, error) {
		if err := ctx.Err(); err != nil {
			return servicecall.Recipient{}, err
		}
		recipient, err := resolve(ctx, route)
		if err != nil {
			return servicecall.Recipient{}, err
		}
		id, ok := active[route.ServiceID]
		if !ok || route.Session == nil || recipient.Transport == nil || recipient.Transport.Handle() != route.Session || route.Session.Instance().ServiceID != route.ServiceID {
			return servicecall.Recipient{}, ErrClosed
		}
		accepted, err := keys(ctx, httpsig.Gateway, route.ServiceID, id)
		if err != nil {
			return servicecall.Recipient{}, err
		}
		if err := ctx.Err(); err != nil {
			return servicecall.Recipient{}, err
		}
		if accepted.Key.ID != id || len(accepted.Key.Secret) < 32 || len(accepted.Key.Secret) > 4096 || !accepted.NotAfter.After(time.Now()) {
			return servicecall.Recipient{}, ErrClosed
		}
		recipient.Key = accepted.Key
		recipient.Key.Secret = slices.Clone(accepted.Key.Secret)
		if recipient.ValidUntil.IsZero() || accepted.NotAfter.Before(recipient.ValidUntil) {
			recipient.ValidUntil = accepted.NotAfter
		}
		return recipient, nil
	}
}

func newRuntime(tunnel tunnelOwner, server *http.Server, limits servicecall.ConnectionLimits, maxRequests int) *Runtime {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Runtime{tunnel: tunnel, server: server, handler: server.Handler, maxRequests: maxRequests, cancel: cancel, serveDone: make(chan struct{}), closed: make(chan struct{}), force: make(chan struct{})}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	server.Handler = servicecall.ComposeRuntimeHandler(server.Handler, func(next http.Handler) http.Handler { r.handler = next; return http.HandlerFunc(r.serveHTTP) })
	// Wrap when Serve receives the socket, rather than opening a listener here.
	r.connectionLimits = limits
	return r
}

func (r *Runtime) serveHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	if !r.started || r.stopping {
		r.mu.Unlock()
		servicecall.RejectRuntime(w, req, http.StatusServiceUnavailable)
		return
	}
	if r.active >= r.maxRequests {
		w.Header().Set("Retry-After", "1")
		r.mu.Unlock()
		servicecall.RejectRuntime(w, req, http.StatusTooManyRequests)
		return
	}
	r.active++
	r.handlers.Add(1)
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.active--; r.mu.Unlock(); r.handlers.Done() }()
	if r.wss != nil && req.URL.Path == "/tunnel" {
		r.wss.ServeHTTP(w, req)
		return
	}
	if err := r.ready(req.Context()); err != nil {
		servicecall.RejectRuntime(w, req, http.StatusServiceUnavailable)
		return
	}
	r.handler.ServeHTTP(w, req)
}

// Ready requires both listeners and the actual QUIC/control/replay/key health
// boundary. The real replay restart barrier is never bypassed for service calls.
func (r *Runtime) Ready(ctx context.Context) error {
	r.mu.Lock()
	if !r.started || r.stopping || r.active >= r.maxRequests {
		r.mu.Unlock()
		return ErrClosed
	}
	r.active++
	r.handlers.Add(1)
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.active--; r.mu.Unlock(); r.handlers.Done() }()
	return r.ready(ctx)
}

func (r *Runtime) ready(ctx context.Context) error {
	r.mu.Lock()
	serving := r.started && r.httpServing && !r.stopping
	r.mu.Unlock()
	if !serving {
		return ErrClosed
	}
	if err := r.tunnel.Ready(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	stopped := r.stopping || !r.httpServing
	r.mu.Unlock()
	if stopped {
		return ErrClosed
	}
	return nil
}

// Serve takes both sockets on the first valid invocation. Either listener's
// termination stops the whole runtime. Subsequent/rejected calls retain caller
// ownership. TCP quotas apply before TLS; QUIC has its own bounded reservations.
func (r *Runtime) Serve(listener net.Listener, packet net.PacketConn) error {
	if listener == nil || packet == nil {
		return servicecall.ErrConfig
	}
	limited, err := servicecall.LimitListener(listener, r.connectionLimits)
	if err != nil {
		return err
	}
	r.mu.Lock()
	if r.started || r.stopping {
		r.mu.Unlock()
		return ErrClosed
	}
	r.started = true
	r.listener = limited
	r.packet = packet
	if len(r.publications) > 0 {
		var publications context.Context
		publications, r.stopPublications = context.WithCancel(context.Background())
		for _, config := range r.publications {
			r.handlers.Add(1)
			go r.runOutgoingPublication(publications, config)
		}
	}
	r.mu.Unlock()
	type serveResult struct {
		err  error
		http bool
	}
	results := make(chan serveResult, 2)
	go func() {
		results <- serveResult{r.server.ServeTLS(&servingListener{Listener: limited, runtime: r}, "", ""), true}
	}()
	go func() { results <- serveResult{r.tunnel.Serve(packet), false} }()
	var first, failure error
	for i := 0; i < 2; i++ {
		result := <-results
		if i == 0 {
			first = result.err
		}
		r.mu.Lock()
		intentional := r.stopping && (result.http && errors.Is(result.err, http.ErrServerClosed) || !result.http && errors.Is(result.err, quictunnel.ErrRuntimeClosed))
		r.mu.Unlock()
		if !intentional {
			if failure == nil {
				failure = result.err
			}
			r.stop()
		}
	}

	close(r.serveDone)
	if failure != nil {
		return failure
	}
	return first
}

func (r *Runtime) stop() {
	r.forceOnce.Do(func() { close(r.force) })
	r.beginShutdown(false, time.Time{})
	r.cancel()
	r.tunnel.Stop()
}

func (r *Runtime) beginShutdown(graceful bool, deadline time.Time) {
	r.stopOnce.Do(func() {
		r.mu.Lock()
		r.stopping = true
		if r.stopPublications != nil {
			r.stopPublications()
		}
		started, listener := r.started, r.listener
		r.mu.Unlock()
		handlersDone := make(chan struct{})
		go func() { r.handlers.Wait(); close(handlersDone) }()
		var grace context.Context
		var cancel context.CancelFunc
		var tunnelDone <-chan struct{}
		httpDone := make(chan struct{})
		if graceful {
			limit := time.Now().Add(30 * time.Second)
			if deadline.IsZero() || deadline.After(limit) {
				deadline = limit
			}
			grace, cancel = context.WithDeadline(context.Background(), deadline)
			tunnelDone = r.tunnel.BeginDrain(deadline)
			go func() { _ = r.server.Shutdown(grace); close(httpDone) }()
		}
		go func() {
			if graceful {
				// Each channel is observed once. A slow session cannot give another
				// listener or handler a fresh budget, and abort does not wait on callbacks.
				for tunnelDone != nil || httpDone != nil || handlersDone != nil {
					select {
					case <-tunnelDone:
						tunnelDone = nil
					case <-httpDone:
						httpDone = nil
					case <-handlersDone:
						handlersDone = nil
					case <-grace.Done():
						goto force
					case <-r.force:
						goto force
					}
				}
			}
		force:
			if cancel != nil {
				cancel()
			}
			r.cancel()
			r.tunnel.Stop()
			_ = r.server.Close()
			if listener != nil {
				_ = listener.Close()
			}
			if started {
				<-r.serveDone
			}
			r.handlers.Wait()
			r.closeErr = r.tunnel.Shutdown(context.Background())
			if r.packet != nil {
				_ = r.packet.Close()
			}
			close(r.closed)
		}()
	})
}

// GracefulShutdown rejects new work immediately, then gives HTTP handlers and
// QUIC reconnect handshakes one shared budget: the earlier of ctx's deadline and
// 30 seconds. Context cancellation or Shutdown aborts the grace period. Stores
// remain owned through actual cleanup even if this caller stops waiting. The
// first graceful call fixes the maximum budget; later calls cannot extend it.
func (r *Runtime) GracefulShutdown(ctx context.Context) error {
	deadline, _ := ctx.Deadline()
	r.beginShutdown(true, deadline)
	select {
	case <-r.closed:
		return r.closeErr
	default:
	}
	select {
	case <-r.closed:
		return r.closeErr
	case <-ctx.Done():
		r.stop()
		return ctx.Err()
	}
}

// Shutdown cancels ingress immediately, then retains shared stores until all
// HTTP handlers and native owners have actually returned. Caller timeout never
// releases ownership; background cleanup continues and may be awaited again.
func (r *Runtime) Shutdown(ctx context.Context) error {
	r.stop()
	select {
	case <-r.closed:
		return r.closeErr
	default:
	}
	select {
	case <-r.closed:
		return r.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Accept is reached only after ServeTLS has validated its static configuration.
// Mark a failed listener unavailable before the Serve goroutine reports it.
type servingListener struct {
	net.Listener
	runtime *Runtime
}

func (l *servingListener) Accept() (net.Conn, error) {
	l.runtime.mu.Lock()
	l.runtime.httpServing = !l.runtime.stopping
	l.runtime.mu.Unlock()
	conn, err := l.Listener.Accept()
	if err != nil {
		l.runtime.mu.Lock()
		l.runtime.httpServing = false
		l.runtime.mu.Unlock()
	}
	return conn, err
}

// Revocation reads share the runtime's owned control state and handler shutdown.
// A caller cannot inject another borrowed database into this endpoint.
func bindRevocationStore(config servicecall.Config, store *controlstate.Store) (servicecall.Config, error) {
	if config.Revocations != nil {
		if config.Revocations.Store != nil || store == nil {
			return servicecall.Config{}, servicecall.ErrConfig
		}
		owned := *config.Revocations
		owned.Store = store
		config.Revocations = &owned
	}
	if config.CredentialRevocations != nil {
		if config.CredentialRevocations.Store != nil || store == nil {
			return servicecall.Config{}, servicecall.ErrConfig
		}
		owned := *config.CredentialRevocations
		owned.Store = store
		config.CredentialRevocations = &owned
	}
	if config.SessionRevocations != nil {
		if config.SessionRevocations.Store != nil || store == nil {
			return servicecall.Config{}, servicecall.ErrConfig
		}
		owned := *config.SessionRevocations
		owned.Store = store
		config.SessionRevocations = &owned
	}
	return config, nil
}
