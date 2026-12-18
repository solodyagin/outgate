// Package servicecall serves signed interservice calls on a dedicated mTLS listener.
package servicecall

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/peeridentity"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/resourcebudget"
)

var (
	ErrConfig      = errors.New("outgate: invalid service listener configuration")
	ErrForbidden   = errors.New("outgate: service call forbidden")
	ErrRateLimited = errors.New("outgate: service call rate limited")
)

type Peer = peeridentity.Peer

type Call struct {
	Peer                          Peer
	GrantID, Target, Method, Path string
	RawURI                        string // original signed URI; Path is already decoded
	KeyID                         string
	User                          delegation.Identity
	HasUser                       bool
}

type Transport interface {
	http.RoundTripper
	Handle() *registry.Session
}

type Recipient struct {
	Transport  Transport
	Key        delivery.Key
	ValidUntil time.Time // optional additional security deadline
}

type Replay interface {
	httpsig.ReplayStore
	Ready(context.Context) error
}

type Config struct {
	discovery             *stateAdmission             // installed by BindStateAdmission
	SessionRevocations    *SessionRevocationConfig    // explicit issuer POST; nil keeps404
	CredentialRevocations *CredentialRevocationConfig // explicit credential GET scope; nil rejects scope
	Revocations           *RevocationConfig           // explicit authenticated user snapshot endpoint; nil keeps404
	// Requests optionally shares owned-exchange total/per-target reservations.
	// Nil leaves this boundary unconfigured; connection and runtime caps still apply.
	Requests *resourcebudget.RequestBudget
	// Streams optionally shares SSE total/verified issuer+sid reservations.
	Streams *resourcebudget.StreamBudget
	// Renewal explicitly enables renewable security for dispatched exchanges.
	// RenewSecurity must recheck the SAME call, accepted key bytes and recipient;
	// it may not authenticate/rate-charge again, select a route or reserve replay.
	// The returned fresh deadline must be future and at most five seconds away.
	Renewal            *SecurityRenewal
	RenewSecurity      func(context.Context, Call, delivery.Key, registry.Decision, Recipient) (time.Time, error)
	HTTP               HTTPPolicy
	GlobalRate         GlobalRate
	Certificate        tls.Certificate
	ClientRoots        *x509.CertPool
	TrustDomain        string
	AllowedAuthorities []string // exact Host/:authority values, including configured ports
	AttributeHeaders   map[string]string
	Issuer             *delegation.Verifier // local-only; mutually exclusive with ManagedIssuer
	ManagedIssuer      *delegation.Issuer   // explicit shared bounded unknown-kid refresh
	Routes             *registry.Registry
	Replay             Replay
	ReplayNamespace    string

	// Authenticate applies caller rate limits, grant/SPKI binding, credential
	// revocation and accepted key lookup. GrantID and KeyID are peer hints.
	Authenticate func(context.Context, Peer, string, string) (delivery.Key, error)
	// Authorize checks current control/revocation and path/method/delegation
	// policy. The deadline applies to the whole exchange unless explicit renewal
	// replaces its soft freshness bound after durable admission.
	Authorize func(context.Context, Call) (time.Time, error)
	// Resolve selects a live transport and a distinct recipient signing key
	// from trusted state, including the selected recipient's revocation state.
	Resolve func(context.Context, registry.Decision) (Recipient, error)
	// Revalidate checks the same call/key/recipient after durable replay commit.
	// It must not select another session, reserve another nonce or send a request.
	Revalidate func(context.Context, Call, delivery.Key, registry.Decision, Recipient) error
	// RewriteResponse optionally overrides the built-in mount header rewriting.
	// It runs only for routes that negotiated rewriting, before headers are sent.
	RewriteResponse func(registry.Decision, *http.Response) error
}

type ingressConnectionKey struct{}

type handler struct {
	config                Config
	verifier              *delivery.Verifier
	signer                *httpsig.Profile
	authorities           map[string]struct{}
	revocations           *revocationEndpoint
	credentialRevocations *revocationEndpoint
	publications          *sessionRevocationEndpoint
}

// NewServer prepares the dedicated mTLS listener. The runtime owns listener
// startup, shutdown, connection quotas, security state and replay lifecycle.
// Preserve Handler/ConnContext and use ShutdownServer before closing borrowed
// stores when renewal is enabled.
func NewServer(config Config) (*http.Server, error) {
	if config.SessionRevocations != nil && config.SessionRevocations.Authority != nil && config.Revocations != nil && config.Revocations.PublicationHealth != config.SessionRevocations.Authority {
		return nil, ErrConfig
	}
	revocations, err := newRevocationEndpoint(config.Revocations)
	if err != nil {
		return nil, err
	}
	credentialRevocations, err := newCredentialRevocationEndpoint(config.CredentialRevocations)
	if err != nil {
		return nil, err
	}
	publications, err := newSessionRevocationEndpoint(config.SessionRevocations, config.TrustDomain)
	if err != nil {
		return nil, err
	}
	policy, err := config.HTTP.normalized()
	if err != nil {
		return nil, err
	}
	if config.Requests != nil && config.Requests.Limits().Total == 0 {
		return nil, ErrConfig
	}
	if config.Streams != nil && config.Streams.Limits().Total == 0 {
		return nil, ErrConfig
	}
	if (config.Renewal == nil) != (config.RenewSecurity == nil) || config.Renewal != nil && config.Renewal.options.MaxActive == 0 {
		return nil, ErrConfig
	}
	config.HTTP = policy
	bucket, err := newRequestBucket(config.GlobalRate)
	if err != nil {
		return nil, err
	}
	if len(config.AllowedAuthorities) == 0 {
		return nil, ErrConfig
	}
	authorities := make(map[string]struct{}, len(config.AllowedAuthorities))
	for _, host := range config.AllowedAuthorities {
		if v1.ValidateHTTPRequestMetadata(http.MethodGet, host, "/", []v1.Header{}) != nil {
			return nil, ErrConfig
		}
		if _, duplicate := authorities[host]; duplicate {
			return nil, ErrConfig
		}
		authorities[host] = struct{}{}
	}
	if !peeridentity.ValidTrustDomain(config.TrustDomain) ||
		len(config.Certificate.Certificate) == 0 || config.Certificate.PrivateKey == nil || config.ClientRoots == nil ||
		config.Routes == nil || config.Replay == nil || !httpsig.ValidReplayNamespace(config.ReplayNamespace) ||
		config.Authenticate == nil || config.Authorize == nil || config.Resolve == nil {
		return nil, ErrConfig
	}
	verifier, err := delivery.New(delivery.Config{Leg: httpsig.Call, AttributeHeaders: config.AttributeHeaders, JWT: config.Issuer, Issuer: config.ManagedIssuer})
	if err != nil {
		return nil, ErrConfig
	}
	attributes := make([]string, 0, len(config.AttributeHeaders))
	for _, name := range config.AttributeHeaders {
		name = strings.ToLower(name)
		if isForwardingHeader(name) {
			return nil, ErrConfig
		}
		attributes = append(attributes, name)
	}
	signer, err := httpsig.New(httpsig.Config{Leg: httpsig.Gateway, AttributeHeaders: attributes})
	if err != nil {
		return nil, ErrConfig
	}
	var owners *handlerOwners
	var connContext func(context.Context, net.Conn) context.Context
	if config.discovery != nil || config.Renewal != nil || revocations != nil || credentialRevocations != nil || publications != nil {
		owners = newHandlerOwners()
		connContext = func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, ingressConnectionKey{}, conn)
		}
	}
	headerTimeout := 5 * time.Second
	if publications != nil {
		headerTimeout = min(headerTimeout, publications.timeout)
	}
	return &http.Server{
		ConnContext: connContext,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: config.ClientRoots.Clone(), Certificates: []tls.Certificate{config.Certificate}},
		ReadHeaderTimeout: headerTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    32768,
		Handler:           &ingressHandler{next: &handler{config: config, verifier: verifier, signer: signer, authorities: authorities, revocations: revocations, credentialRevocations: credentialRevocations, publications: publications}, bucket: bucket, policy: policy, owners: owners, publications: publications != nil, publicationTimeout: headerTimeout},
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	now := time.Now()
	discovery := h.config.discovery != nil && req.URL != nil && v1.MatchesPrefix("/outgate/discovery", req.URL.Path)
	peer, ok := verifiedPeer(req.TLS, h.config.TrustDomain, now)
	if !ok {
		if h.publications != nil && canonicalSessionPath(req) {
			sessionError(w, req, 401, "unauthenticated")
			return
		}
		if discovery {
			rejectRead(w, req, http.StatusUnauthorized)
			return
		}
		rejectRequest(w, req, http.StatusUnauthorized)
		return
	}
	if _, allowed := h.authorities[req.Host]; !allowed {
		if discovery {
			rejectRead(w, req, http.StatusMisdirectedRequest)
			return
		}
		rejectRequest(w, req, http.StatusMisdirectedRequest)
		return
	}
	if h.publications != nil && canonicalSessionPath(req) {
		h.publications.serve(w, req, peer)
		return
	}
	meta, fields, err := requestMetadata(req)
	if err != nil {
		if discovery || (h.revocations != nil || h.credentialRevocations != nil) && req.URL != nil && req.URL.Path == "/outgate/revocations" && req.URL.RawPath == "" {
			rejectRead(w, req, http.StatusBadRequest)
			return
		}

		rejectRequest(w, req, http.StatusUnauthorized)
		return
	}
	path, _ := v1.DecodeRoutePath(meta.RawURI) // metadata validation already checked it
	if path == "/outgate/revocations" && req.URL.Path == path && req.URL.RawPath == "" && (h.revocations != nil || h.credentialRevocations != nil) {
		if len(req.URL.RawQuery) > 512 {
			rejectRead(w, req, http.StatusBadRequest)
			return
		}
		endpoint := h.revocations
		if query, err := url.ParseQuery(req.URL.RawQuery); err == nil && query.Get("scope") == "credential" {
			endpoint = h.credentialRevocations
		}
		if endpoint == nil {
			rejectRead(w, req, http.StatusBadRequest)
			return
		}
		endpoint.serve(w, req, peer, fields.Get("X-Outgate-Deployment-Grant-Id"))
		return
	}
	if v1.MatchesPrefix("/outgate/session-revocations", path) {
		rejectRead(w, req, http.StatusNotFound)
		return
	}
	if discovery {
		h.serveDiscovery(w, req, peer, fields.Get("X-Outgate-Deployment-Grant-Id"))
		return
	}
	if v1.MatchesPrefix("/outgate/discovery", path) || v1.MatchesPrefix("/outgate/revocations", path) {
		rejectRequest(w, req, http.StatusNotFound)
		return
	}
	input, err := httpsig.ParseSignatureInput(fields.Get("Signature-Input"))
	if err != nil || input.Label != httpsig.Call || fields.Get("X-Outgate-Caller-Service") != peer.ServiceID ||
		fields.Get("X-Outgate-Deployment-Grant-Id") == "" {
		rejectRequest(w, req, http.StatusUnauthorized)
		return
	}
	deadline := now.Add(5 * time.Second)
	if peer.Certificate.NotAfter.Before(deadline) {
		deadline = peer.Certificate.NotAfter
	}
	admission, cancel := context.WithDeadline(req.Context(), deadline)
	defer cancel()
	grantID := fields.Get("X-Outgate-Deployment-Grant-Id")
	key, err := h.config.Authenticate(admission, peer, grantID, input.Params.KeyID)
	if err != nil {
		rejectRequest(w, req, statusFor(err))
		return
	}
	binding := delivery.Binding{Caller: peer.ServiceID, Target: fields.Get("X-Outgate-Target-Service"), GrantID: grantID}
	verified, err := h.verifier.VerifyContext(admission, meta, key, binding)
	if err != nil {
		rejectRequest(w, req, http.StatusUnauthorized)
		return
	}
	identity, hasUser := verified.Identity()
	call := Call{Peer: peer, GrantID: grantID, Target: binding.Target,
		Method: meta.Method, Path: path, RawURI: meta.RawURI, KeyID: key.ID, User: identity, HasUser: hasUser}
	until, err := h.config.Authorize(admission, call)
	if err != nil {
		rejectRequest(w, req, statusFor(err))
		return
	}
	if hasUser && identity.ExpiresAt.Before(until) {
		until = identity.ExpiresAt
	}
	if until.Before(deadline) {
		deadline = until
	}
	ctx, stop := context.WithDeadline(admission, deadline)
	defer stop()
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		rejectRequest(w, req, http.StatusServiceUnavailable)
		return
	}

	var expected *uint64
	if revision := fields.Get("X-Outgate-Expected-Route-Revision"); revision != "" {
		value, _ := strconv.ParseUint(revision, 10, 64) // verified canonical positive u64
		expected = &value
	}
	route := h.config.Routes.Lookup(meta.RawURI, binding.Target, expected)
	if route.Session == nil {
		status := route.Status
		if status == 0 {
			status = http.StatusServiceUnavailable
		}
		rejectRequest(w, req, status)
		return
	}
	if err := h.config.Routes.CanDispatchRoute(route, meta.RawURI); err != nil {
		rejectRequest(w, req, statusFor(err))
		return
	}
	var owner *requestOwner
	if h.config.Requests != nil || h.config.Streams != nil || h.config.Renewal != nil {
		owner = &requestOwner{refs: 1}
		defer owner.release()
	}
	if h.config.Requests != nil {
		lease, err := h.config.Requests.Acquire(route.ServiceID)
		if err != nil {
			if errors.Is(err, resourcebudget.ErrFull) {
				w.Header().Set("Retry-After", "1")
				if req.ProtoMajor == 1 {
					w.Header().Set("Connection", "close")
				}
				rejectRequest(w, req, http.StatusTooManyRequests)
			} else {
				rejectRequest(w, req, http.StatusServiceUnavailable)
			}
			return
		}
		owner.lease = lease
	}
	if h.config.Renewal != nil {
		slot, err := h.config.Renewal.acquire()
		if err != nil {
			w.Header().Set("Retry-After", "1")
			if req.ProtoMajor == 1 {
				w.Header().Set("Connection", "close")
			}
			rejectRequest(w, req, http.StatusTooManyRequests)
			return
		}
		owner.renewal = slot
	}
	recipient, err := h.config.Resolve(ctx, route)
	if err != nil {
		rejectRequest(w, req, statusFor(err))
		return
	}
	if recipient.Transport == nil || recipient.Transport.Handle() != route.Session ||
		subtle.ConstantTimeCompare(key.Secret, recipient.Key.Secret) == 1 {
		rejectRequest(w, req, http.StatusServiceUnavailable)
		return
	}
	if !recipient.ValidUntil.IsZero() && recipient.ValidUntil.Before(deadline) {
		deadline = recipient.ValidUntil
		var release context.CancelFunc
		ctx, release = context.WithDeadline(ctx, deadline)
		defer release()
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		rejectRequest(w, req, http.StatusServiceUnavailable)
		return
	}
	if err := h.config.Replay.Ready(ctx); err != nil {
		rejectRequest(w, req, http.StatusServiceUnavailable)
		return
	}
	// Prepare the egress signature before spending a nonce on a configuration
	// error. No I/O occurs here and the request body remains on the ingress.
	outgoing, err := h.outgoing(req, meta, route, recipient.Key)
	if err != nil {
		rejectRequest(w, req, http.StatusServiceUnavailable)
		return
	}
	if err := h.config.Routes.CanDispatchRoute(route, meta.RawURI); err != nil {
		rejectRequest(w, req, statusFor(err))
		return
	}
	if err := verified.Signature().Reserve(ctx, h.config.Replay, h.config.ReplayNamespace, time.Now()); err != nil {
		rejectRequest(w, req, statusFor(err))
		return
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		rejectRequest(w, req, http.StatusServiceUnavailable)
		return
	}
	if !verified.Signature().ValidAt(time.Now()) {
		rejectRequest(w, req, http.StatusUnauthorized)
		return
	}
	if h.config.Revalidate != nil {
		if err := h.config.Revalidate(ctx, call, key, route, recipient); err != nil {
			rejectRequest(w, req, statusFor(err))
			return
		}
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		rejectRequest(w, req, http.StatusServiceUnavailable)
		return
	}
	if err := h.config.Routes.CanDispatchRoute(route, meta.RawURI); err != nil {
		rejectRequest(w, req, statusFor(err))
		return
	}
	exchangeBase := ctx
	ioDeadline := deadline
	if h.config.Renewal != nil {
		// Admission/replay/signatures retain the original short deadline. Only
		// the dispatched exchange gets an explicitly renewed authorization.
		ioDeadline = peer.Certificate.NotAfter
		if !recipient.ValidUntil.IsZero() {
			ioDeadline = earliest(ioDeadline, recipient.ValidUntil)
		}
		if hasUser {
			ioDeadline = earliest(ioDeadline, identity.ExpiresAt)
		}
		var end context.CancelFunc
		exchangeBase, end = context.WithDeadline(req.Context(), ioDeadline)
		defer end()
	}
	exchange, cancelExchange := context.WithCancelCause(exchangeBase)
	defer cancelExchange(nil)
	controller := http.NewResponseController(w)
	ioState := &exchangeIO{controller: controller, cancel: cancelExchange}
	abort := ioState.fail
	wakeDone := make(chan struct{})
	stopWake := context.AfterFunc(exchange, func() {
		defer close(wakeDone)
		ioState.abort()
		ioState.mu.Lock()
		headersSent := ioState.headersSent
		ioState.mu.Unlock()
		if h.config.Renewal != nil && (headersSent || errors.Is(context.Cause(exchange), errSecurityLease)) {
			// A checker may ignore cancellation. Interrupt native I/O before
			// waiting for it, while keeping runtime/store ownership alive.
			if req.ProtoMajor == 1 {
				if conn, ok := req.Context().Value(ingressConnectionKey{}).(net.Conn); ok {
					_ = conn.Close()
				}
			} else {
				_ = controller.SetWriteDeadline(time.Now())
			}
		}
	})
	defer func() {
		if !stopWake() {
			<-wakeDone
		}
	}()
	if h.config.Renewal != nil {
		security := startExchangeSecurity(exchange, deadline, h.config.Renewal.options, abort, func(check context.Context) (time.Time, error) {
			return h.config.RenewSecurity(check, call, key, route, recipient)
		})
		defer security.Stop()
	}
	var streamUser resourcebudget.UserSession
	if hasUser {
		streamUser = resourcebudget.UserSession{Issuer: identity.Issuer, SID: identity.SessionID}
	}
	proxy := httputil.ReverseProxy{
		Transport: timedTransport{next: recipient.Transport, ctx: exchange, cancel: abort, policy: h.config.HTTP, ioState: ioState, owner: owner},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL, pr.Out.Host, pr.Out.Header = outgoing.URL, outgoing.Host, outgoing.Header
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if wrapped, ok := w.(*deadlineWriter); ok {
				w = wrapped.ResponseWriter
			}
			_ = controller.SetWriteDeadline(ioDeadline)
			if errors.Is(err, errStreamFull) {
				w.Header().Set("Retry-After", "1")
				if req.ProtoMajor == 1 {
					w.Header().Set("Connection", "close")
				}
				rejectRequest(w, req, http.StatusTooManyRequests)
				return
			}
			reject(w, ioState.status(exchange, http.StatusBadGateway))
		},
	}
	proxy.ModifyResponse = func(response *http.Response) error {
		if route.Session.Instance().RewriteMountHeaders {
			if h.config.RewriteResponse != nil {
				if err := h.config.RewriteResponse(route, response); err != nil {
					return err
				}
			} else if err := RewriteMountResponse(route.Prefix, meta.RawURI, response); err != nil {
				return err
			}
		}
		// Classify the final response, including custom header rewriting. The
		// request has already been dispatched; quota rejection must never retry.
		if h.config.Streams != nil && req.Method != http.MethodHead && response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusNotModified && isEventStream(response.Header) {
			lease, err := h.config.Streams.Acquire(streamUser)
			if errors.Is(err, resourcebudget.ErrFull) {
				return errStreamFull
			}
			if err != nil {
				return err
			}
			// The handler reference remains live; all tracked body cleanup and
			// in-flight Read calls must finish before this stream is released.
			owner.stream = lease
		}
		return nil
	}
	response := http.NewResponseController(w)
	_ = response.SetReadDeadline(ioDeadline)
	_ = response.SetWriteDeadline(ioDeadline)
	proxy.ServeHTTP(&deadlineWriter{ResponseWriter: w, ctx: exchange, idle: h.config.HTTP.BodyIdleTimeout, cancel: abort, ioState: ioState}, req.WithContext(exchange))
}

func verifiedPeer(state *tls.ConnectionState, domain string, now time.Time) (Peer, bool) {
	return peeridentity.Read(state, domain, now)
}

func validID(id string, limit int) bool { return peeridentity.ValidID(id, limit) }

func statusFor(err error) int {
	switch {
	case errors.Is(err, delivery.ErrDelivery), errors.Is(err, httpsig.ErrAuth), errors.Is(err, httpsig.ErrReplay):
		return http.StatusUnauthorized
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, ErrRateLimited), errors.Is(err, httpsig.ErrReplayCallerQuota):
		return http.StatusTooManyRequests
	case errors.Is(err, registry.ErrRevisionConflict):
		return http.StatusConflict
	default:
		return http.StatusServiceUnavailable
	}
}

func reject(w http.ResponseWriter, status int) {
	if status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "1")
	}
	if status == http.StatusConflict {
		w.Header().Set("X-Outgate-Error-Code", "route_revision_conflict")
	}
	http.Error(w, http.StatusText(status), status)
}

func canonicalSessionPath(r *http.Request) bool {
	return r.URL != nil && r.URL.Path == sessionRevocationPath && r.URL.RawPath == ""
}
