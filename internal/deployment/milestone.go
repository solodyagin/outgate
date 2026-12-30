package deployment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/replay"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/keyring"
	"github.com/solodyagin/outgate/internal/publichttp"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/servicecall"
	"github.com/solodyagin/outgate/internal/tlsfiles"
	"github.com/solodyagin/outgate/internal/transport/quictunnel"
)

const MilestoneProfile = "public-http-milestone-v1"
const mixedMilestoneProfile = "mixed-http-milestone-v1"
const milestoneUploadPath = "/upload"

var ErrMilestone = errors.New("outgate: HTTP milestone unavailable")

// MilestoneInstallation is a separate, deliberately bounded installation
// contract. It does not accept or ignore settings from the full production YAML.
// Demo listeners default to loopback. Mixed uploads can opt into an isolated private network.
type MilestoneInstallation struct {
	Profile         string        `json:"profile"`
	HTTPS           string        `json:"https"`
	QUIC            string        `json:"quic"`
	WSS             bool          `json:"wss,omitempty"`
	MixedUpload     bool          `json:"mixed_upload,omitempty"`
	PrivateNetwork  bool          `json:"private_network,omitempty"`
	ServiceHTTPS    string        `json:"service_https"`
	ControlEpoch    [32]byte      `json:"control_epoch"`
	ReplayEpoch     [32]byte      `json:"replay_epoch"`
	ValidUntil      time.Time     `json:"valid_until"`
	MinimumRevision uint64        `json:"minimum_revision"`
	JWT             *milestoneJWT `json:"jwt,omitempty"`
}

func (c MilestoneInstallation) paths() []string {
	paths := []string{"/hello"}
	if c.Profile != protectedMilestoneProfile {
		return paths
	}
	paths = append(paths, "/protected")
	if c.MixedUpload {
		paths = append(paths, milestoneUploadPath)
	}
	if c.JWT != nil {
		if c.JWT.BrowserSSE {
			paths = append(paths, milestoneBrowserEvents)
		}
		if c.JWT.BrowserWebSocket {
			paths = append(paths, milestoneBrowserSocket)
		}
	}
	return paths
}

func milestoneAddress(address string, private bool) bool {
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || ip == nil || portErr != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return false
	}
	if private {
		return ip.To4() != nil && ip.IsPrivate() && ip.String() == host
	}
	return ip.IsLoopback()
}

func (c MilestoneInstallation) validate() error {
	if c.PrivateNetwork && (!c.MixedUpload || hostMilestone(c.HTTPS) != hostMilestone(c.QUIC) ||
		hostMilestone(c.HTTPS) != hostMilestone(c.ServiceHTTPS)) {
		return ErrMilestone
	}
	if c.MixedUpload && (c.JWT == nil || !c.WSS) || (c.Profile != MilestoneProfile && c.Profile != mixedMilestoneProfile && c.Profile != protectedMilestoneProfile) ||
		(c.Profile == protectedMilestoneProfile) != (c.JWT != nil) || !milestoneAddress(c.HTTPS, c.PrivateNetwork) || !milestoneAddress(c.QUIC, c.PrivateNetwork) || !milestoneAddress(c.ServiceHTTPS, c.PrivateNetwork) || c.HTTPS == c.ServiceHTTPS || c.ControlEpoch == ([32]byte{}) || c.ReplayEpoch == ([32]byte{}) || c.ControlEpoch == c.ReplayEpoch || c.MinimumRevision == 0 || !time.Now().Before(c.ValidUntil) {
		return ErrMilestone
	}
	if c.JWT != nil {
		if (c.JWT.JWKSURL == "") == (len(c.JWT.DelegationKey) == 0) || c.ValidUntil.After(time.Now().Add(5*time.Minute)) {
			return ErrMilestone
		}
		if c.JWT.JWKSURL == "" {
			if _, err := c.JWT.verifier(c.ValidUntil); err != nil {
				return ErrMilestone
			}
		}
	}
	return nil
}

func loadMilestone(name string) (MilestoneInstallation, string, error) {
	var c MilestoneInstallation
	root, err := filepath.Abs(filepath.Dir(name))
	if err != nil {
		return c, "", ErrMilestone
	}
	f, err := os.Open(name)
	if err != nil {
		return c, "", ErrMilestone
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > v1.MaxControlBytes {
		return c, "", ErrMilestone
	}
	b, err := io.ReadAll(io.LimitReader(f, v1.MaxControlBytes+1))
	if err != nil || len(b) > v1.MaxControlBytes || v1.ValidateControlJSON(b) != nil {
		return c, "", ErrMilestone
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil {
		return c, "", ErrMilestone
	}
	for _, key := range []string{"profile", "https", "quic", "service_https", "control_epoch", "replay_epoch", "valid_until", "minimum_revision"} {
		if fields[key] == nil {
			return c, "", ErrMilestone
		}
	}
	// Wire helper rejects duplicates; disallow unknown installation settings.
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || c.validate() != nil {
		return c, "", ErrMilestone
	}
	if c.JWT != nil {
		var jwtFields map[string]json.RawMessage
		expectedFields := 9
		if c.WSS {
			expectedFields++
		}
		if c.MixedUpload {
			expectedFields++
		}
		if c.PrivateNetwork {
			expectedFields++
		}
		if len(fields) != expectedFields || json.Unmarshal(fields["jwt"], &jwtFields) != nil || jwtFields["issuer"] == nil ||
			(c.JWT.JWKSURL == "" && jwtFields["delegation_key"] == nil) || (c.JWT.JWKSURL != "" && jwtFields["jwks_url"] == nil) {
			return c, "", ErrMilestone
		}
		expected := 2
		if c.JWT.PublisherGrantID != "" {
			expected++
			if jwtFields["publisher_grant_id"] == nil || !validMilestonePublisherGrant(c.JWT.PublisherGrantID) {
				return c, "", ErrMilestone
			}
		}
		if c.JWT.BrowserSSE {
			expected++
			if jwtFields["browser_sse"] == nil {
				return c, "", ErrMilestone
			}
		}
		if c.JWT.BrowserWebSocket {
			expected++
			if jwtFields["browser_websocket"] == nil {
				return c, "", ErrMilestone
			}
		}
		if len(jwtFields) != expected {
			return c, "", ErrMilestone
		}
	} else if len(fields) != 8 || c.WSS {
		return c, "", ErrMilestone
	}
	return c, root, nil
}

func milestoneState(root string, c MilestoneInstallation) (controlstate.Config, registry.Config, replay.SQLiteConfig) {
	control := controlstate.Config{Path: filepath.Join(root, "control.db"), Epoch: c.ControlEpoch, Services: map[string][]string{"demo": c.paths()}, CredentialRevocations: &controlstate.CredentialRevocationConfig{Recipients: map[string][]string{"demo": {"demo", "gateway"}}, Capacity: 1024, MaxBatch: 128}}
	routes := registry.Config{ReservedAPIPrefixes: c.paths(), Services: map[string]registry.ServiceConfig{"demo": {AllowedPaths: c.paths(), Rollout: registry.Rollout{Stable: "1.0.0"}}}}
	replayConfig := replay.SQLiteConfig{Path: filepath.Join(root, "replay.db"), Namespace: "outgate:gateway", Epoch: c.ReplayEpoch, Capacity: 2000, CallerCapacity: 1000, AdmittedRPS: 1}
	if c.Profile != MilestoneProfile {
		control.Services["caller"] = []string{"/caller"}
		routes.Services["caller"] = registry.ServiceConfig{AllowedPaths: []string{"/caller"}, Rollout: registry.Rollout{Stable: "1.0.0"}}
		control.CredentialRevocations.Recipients["demo"] = []string{"caller", "demo", "gateway"}
		replayConfig.AdmittedRPS = 2
		replayConfig.AdmittedBurst = 8
	}
	if c.JWT != nil {
		control.UserRevocations = &controlstate.UserRevocationConfig{
			Principals: map[string][]string{"operator:milestone-issuer": {c.JWT.Issuer}},
			Recipients: map[string][]string{"demo": {c.JWT.Issuer}}, Capacity: 128, MaxBatch: 128,
		}
		if c.JWT.PublisherGrantID != "" {
			addMilestonePublisherScopes(c.JWT.Issuer, control, routes)
		}
	}
	return control, routes, replayConfig
}

// RunMilestone runs an explicitly provisioned demo profile with durable
// grant, revocation, replay and registration providers.
func RunMilestone(ctx context.Context, name string) (failure error) {
	if ctx == nil {
		return ErrMilestone
	}
	c, root, err := loadMilestone(name)
	if err != nil {
		return err
	}
	stage := "tls"
	defer func() {
		if failure != nil {
			failure = fmt.Errorf("%w: %s", ErrMilestone, stage)
		}
	}()
	pair, err := tlsfiles.LoadServer(ctx, filepath.Join(root, "gateway.pem"), filepath.Join(root, "gateway-key.pem"))
	if err != nil {
		return err
	}
	roots, rootsUntil, err := tlsfiles.LoadRoots(ctx, filepath.Join(root, "ca.pem"))
	if err != nil {
		return err
	}
	for _, address := range []string{c.HTTPS, c.QUIC, c.ServiceHTTPS} {
		host, _, _ := net.SplitHostPort(address)
		if pair.Certificate.Leaf.VerifyHostname(host) != nil {
			return ErrMilestone
		}
	}
	until := minTimeMilestone(c.ValidUntil, minTimeMilestone(pair.ValidUntil, rootsUntil))
	stage = "keys"
	caller := "demo"
	services := []string{"demo"}
	if c.Profile != MilestoneProfile {
		caller = "caller"
		services = append(services, caller)
	}
	ring, err := keyring.Load(ctx, keyring.Config{Services: services, Callers: map[string][]keyring.Reference{caller: {{ID: "caller-1", SecretFile: filepath.Join(root, "caller.key")}}}, Recipients: map[string]keyring.Recipient{"demo": {ActiveKeyID: "recipient-1", Keys: []keyring.Reference{{ID: "recipient-1", SecretFile: filepath.Join(root, "recipient.key")}}}}, NotAfter: until})
	if err != nil {
		return err
	}
	defer ring.Close()
	control, routes, replayConfig := milestoneState(root, c)
	caps := append(v1.BaselineCapabilities(), "credential_generation", v1.QUICQuiescentFenceCapability)
	policy := quictunnel.RegistrationPolicy{ProtocolMinor: 1, Capabilities: caps, RequiredCapabilities: caps,
		Limits:    v1.RegisterAckLimits{MaxControlBytes: 65536, MaxChunkBytes: 32768, InitialWindowBytes: 65536, MaxHeaderBytes: 32768, MaxRawURIBytes: 8192, MaxInflight: 16, BufferBytes: 1 << 20},
		Timeouts:  v1.RegisterAckTimeouts{RegisterMS: 10000, WriteMS: 10000, CancelAckMS: 10000, StatusIntervalMS: 5000, StatusStaleMS: 15000, DrainMS: 30000},
		Readiness: v1.RegisterAckReadiness{Required: true, IntervalMS: 5000, TimeoutMS: 2000, StaleAfterMS: 15000, FailureThreshold: 3, SuccessThreshold: 2}}
	limits := map[string]servicecall.CallerLimit{"demo": {PerSecond: 10, Burst: 20}}
	signedLimits := limits
	signedRate := servicecall.GlobalRate{PerSecond: 10, Burst: 20}
	if c.Profile != MilestoneProfile {
		signedLimits = map[string]servicecall.CallerLimit{caller: {PerSecond: 2, Burst: 8}}
		signedRate = servicecall.GlobalRate{PerSecond: 2, Burst: 8}
	}
	if c.JWT != nil {
		// The listener also serves the credential and user snapshot polls.
		// Signed admission is still bounded by the single caller's replay budget.
		signedRate.PerSecond = 4
	}
	config := gateway.Config{
		EnableWSS:    c.WSS,
		Tunnel:       quictunnel.SQLiteRuntimeConfig{Control: control, Registry: routes, Replay: replayConfig, MinimumControlRevision: c.MinimumRevision, Certificate: pair.Certificate, ClientRoots: roots, Admission: quictunnel.DurableAdmissionConfig{TrustDomain: "outgate.test", Policy: policy, Limits: quictunnel.RegistrationLimits{PerServicePerMinute: 30, PerIPPerMinute: 30, MaxConcurrent: 2, MaxTrackedIPs: 16}}},
		TunnelLimits: quictunnel.RuntimeLimits{MaxConnections: 4, ConnectionsPerIP: 4, MaxHandshakes: 2, HandshakesPerIP: 2, BufferBytes: 16 << 20, BufferBytesPerService: 8 << 20, ConnectionOverheadBytes: 65536, StreamReceiveWindow: 32768, ConnectionReceiveWindow: 131072},
		Connections:  servicecall.ConnectionLimits{MaxConnections: 16, ConnectionsPerIP: 16}, MaxRequests: 16,
		State: servicecall.StateConfig{Keys: ring.Keys, Callers: signedLimits}, RecipientKeyIDs: ring.RecipientKeyIDs(), KeyHealth: ring.Health,
		Service: servicecall.Config{AllowedAuthorities: []string{c.ServiceHTTPS}, GlobalRate: signedRate, CredentialRevocations: &servicecall.CredentialRevocationConfig{GlobalRate: servicecall.GlobalRate{PerSecond: 10, Burst: 20}, Callers: limits, MaxActive: 4,
			Authorize: func(ctx context.Context, peer servicecall.Peer, grant controlstate.GrantRecord) (time.Time, error) {
				// This immutable installation grants only this exact peer read permission.
				// Endpoint independently rechecks real mTLS, grant, source and revocations.
				knownInstance := peer.InstanceID == "demo-1" || c.MixedUpload && peer.InstanceID == "demo-2"
				if peer.ServiceID != "demo" || !knownInstance || grant.CredentialGeneration != 1 {
					return time.Time{}, servicecall.ErrForbidden
				}
				return ring.Health(ctx)
			}}}}
	if c.JWT != nil {
		stage = "issuer"
		if c.JWT.JWKSURL == "" {
			config.Service.Issuer, err = c.JWT.verifier(until)
			if err != nil {
				return err
			}
		} else {
			plan := c.JWT.issuerPlan(filepath.Join(root, "issuer-jwks-ca.pem"))
			source, err := plan.Load(ctx)
			if err != nil {
				return err
			}
			if err = source.Refresh(ctx); err != nil {
				_ = source.Shutdown(context.Background())
				return err
			}
			sourceCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
			done := make(chan error, 1)
			go func() { done <- source.Run(sourceCtx) }()
			defer func() {
				cancel()
				_ = source.Shutdown(context.Background())
				<-done
			}()
			config, err = source.Bind(config)
			if err != nil {
				return err
			}
		}
		config.State.CheckStoredUser = true
		credentials := config.Service.CredentialRevocations
		config.Service.Revocations = &servicecall.RevocationConfig{
			Authorize: credentials.Authorize, GlobalRate: credentials.GlobalRate, Callers: credentials.Callers, MaxActive: credentials.MaxActive,
		}
		if c.JWT.PublisherGrantID != "" {
			bindMilestonePublisher(&config.Service, *c.JWT, c.ValidUntil, ring.Health)
		}
	}
	stage = "runtime"
	runtime, err := gateway.OpenSQLiteRuntime(ctx, config)
	if err != nil {
		return err
	}
	defer runtime.Shutdown(context.Background())
	stage = "public"
	browser := &publichttp.BrowserConfig{AllowedOrigins: []string{"https://" + c.HTTPS}, APIInlineTypes: []string{"text/plain"}}
	if c.JWT != nil && c.JWT.BrowserSSE {
		browser.SSEPaths = map[string]string{milestoneBrowserEvents: "demo"}
	}
	if c.JWT != nil && c.JWT.BrowserWebSocket {
		browser.WebSocketPaths = map[string]string{milestoneBrowserSocket: "demo"}
	}
	public, err := runtime.NewPublicFrontend(publichttp.Config{Addr: c.HTTPS, Certificate: pair.Certificate, CertificateUntil: until, Authorities: []string{c.HTTPS}, Upstream: "https://127.0.0.1:1", UpstreamRoots: roots, UpstreamRootsUntil: until, FrontendCSP: "script-src 'self'; connect-src 'self'; frame-ancestors 'none'", ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 32768, MaxHeaderFields: 100, MaxRequestLineBytes: 8192, Browser: browser})
	if err != nil {
		return err
	}
	var activatedRoute atomic.Bool
	paths := c.paths()
	original := public.Handler
	public.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedMethod := r.Method == http.MethodGet
		if r.URL.Path == milestoneUploadPath {
			allowedMethod = c.MixedUpload && r.Method == http.MethodPost
		}
		if !slices.Contains(paths, r.URL.Path) || !allowedMethod ||
			(r.Header.Get("Upgrade") != "" && r.URL.Path != milestoneBrowserSocket) {
			http.NotFound(w, r)
			return
		}
		if !activatedRoute.Load() {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		original.ServeHTTP(w, r)
	})
	stage = "listeners"
	var lc net.ListenConfig
	service, err := lc.Listen(ctx, "tcp", c.ServiceHTTPS)
	if err != nil {
		return err
	}
	defer service.Close()
	packet, err := lc.ListenPacket(ctx, "udp", c.QUIC)
	if err != nil {
		return err
	}
	defer packet.Close()
	frontend, err := lc.Listen(ctx, "tcp", c.HTTPS)
	if err != nil {
		return err
	}
	defer frontend.Close()
	serveCtx, stopServing := context.WithCancel(ctx)
	defer stopServing()
	activationFailure := make(chan error, 1)
	activateCtx, cancel := context.WithCancel(serveCtx)
	activated := make(chan struct{})
	go func() {
		defer close(activated)
		timer := time.NewTicker(time.Second)
		defer timer.Stop()
		for {
			select {
			case <-activateCtx.Done():
				return
			case <-timer.C:
				if runtime.Ready(activateCtx) != nil {
					continue
				}
				var err error
				for _, path := range paths {
					if err = runtime.ActivateProvisioned(activateCtx, "demo", path); err != nil {
						break
					}
				}
				if err == nil {
					activatedRoute.Store(true)
					return
				}
				if !errors.Is(err, registry.ErrConflict) && activateCtx.Err() == nil {
					activationFailure <- err
					stopServing()
					return
				}
				// Pending real readiness can lag. Failed commits terminate this owner;
				// no retry or resync is invented for uncertain durable outcomes.
			}
		}
	}()
	err = serveIngress(serveCtx, runtime, public, service, packet, frontend, func() { cancel(); <-activated })
	cancel()
	<-activated
	select {
	case activationErr := <-activationFailure:
		return errors.Join(err, activationErr)
	default:
	}
	return err
}

func minTimeMilestone(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
