package quictunnel

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-sdk/transport/quiccontrol"
	"github.com/solodyagin/outgate-sdk/transport/quichttp"
	"github.com/solodyagin/outgate-sdk/transport/wss"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/peeridentity"
	"github.com/solodyagin/outgate/internal/registry"
)

// RouteSession resolves the same exact handle across both enabled transports.
type RouteSession interface {
	http.RoundTripper
	Handle() *registry.Session
	RoundTripWebSocket(*http.Request) (*http.Response, error)
}

func (r *SQLiteRuntime) Resolve(handle *registry.Session) (RouteSession, error) {
	r.mu.Lock()
	wssBound := r.wssSessions[handle]
	stopping := r.stopping || r.draining
	r.mu.Unlock()
	if stopping {
		return nil, ErrRuntimeClosed
	}
	if wssBound != nil {
		select {
		case <-wssBound.mux.Done():
			return nil, ErrRuntimeClosed
		default:
			return wssBound, nil
		}
	}
	bound, err := r.Session(handle)
	if err != nil {
		return nil, err
	}
	return bound, nil
}

type WSSSession struct {
	mux    *wss.Mux
	handle *registry.Session
	routes *registry.Registry
}

func (s *WSSSession) Handle() *registry.Session { return s.handle }

func (s *WSSSession) RoundTrip(req *http.Request) (*http.Response, error) {
	return s.roundTrip(req, s.mux.RoundTrip)
}

// RoundTripUnlessDraining leaves the body untouched only on a confirmed
// pre-send drain rejection. Publish drain before letting ingress reselect.
func (s *WSSSession) RoundTripUnlessDraining(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, v1.ErrProtocol
	}
	if err := s.routes.CanDispatch(s.handle); err != nil {
		if s.mux.Snapshot().Phase == sessionstate.Draining {
			_ = s.routes.Drain(s.handle)
			return nil, wss.ErrDrainingBeforeSend
		}
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, quichttp.ErrQuiescing
	}
	response, err := s.mux.RoundTripUnlessDraining(req)
	if err == wss.ErrDrainingBeforeSend {
		_ = s.routes.Drain(s.handle)
	}
	return response, err
}

func (s *WSSSession) RoundTripWebSocket(req *http.Request) (*http.Response, error) {
	return s.roundTrip(req, s.mux.RoundTripWebSocket)
}

func (s *WSSSession) roundTrip(req *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	if req == nil {
		return nil, v1.ErrProtocol
	}
	if err := s.routes.CanDispatch(s.handle); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, quichttp.ErrQuiescing
	}
	resp, err := send(req)
	switch {
	case errors.Is(err, wss.ErrBusy):
		return nil, quichttp.ErrBusy
	case errors.Is(err, sessionstate.ErrState):
		return nil, quichttp.ErrQuiescing
	default:
		return resp, err
	}
}

func (r *SQLiteRuntime) ServeWSS(w http.ResponseWriter, req *http.Request) {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	ip, parseErr := netip.ParseAddr(host)
	if err != nil || parseErr != nil || ip.Zone() != "" {
		http.Error(w, "invalid peer", http.StatusUnauthorized)
		return
	}
	ip = ip.Unmap()
	ticket, err := r.reserveHandshake(ip)
	if err != nil {
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}
	defer func() { r.mu.Lock(); r.releaseLocked(ticket); r.mu.Unlock() }()
	policy := r.admission.config.Policy
	withoutQUIC := func(capabilities []string) []string {
		return slices.DeleteFunc(slices.Clone(capabilities), func(capability string) bool {
			return capability == v1.QUICQuiescentFenceCapability
		})
	}
	policy.Capabilities, policy.RequiredCapabilities = withoutQUIC(policy.Capabilities), withoutQUIC(policy.RequiredCapabilities)
	var binding Binding
	var releaseRegistration func()
	defer func() {
		if releaseRegistration != nil {
			releaseRegistration()
		}
		if binding.Release != nil {
			binding.Release()
		}
	}()
	bootstrap, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	defer cancel()
	carrier, err := wss.Accept(w, req.WithContext(bootstrap), "/tunnel", func(ctx context.Context, tlsState tls.ConnectionState, credential string) error {
		peer, ok := peeridentity.Read(&tlsState, r.admission.config.TrustDomain, time.Now())
		if !ok || peer.Certificate.SerialNumber == nil {
			return controlstate.ErrDenied
		}
		if err := r.bindService(ticket, peer.ServiceID); err != nil {
			return err
		}
		release, err := r.admission.gate.enter(ip)
		if err != nil {
			return err
		}
		releaseRegistration = release
		identity := controlstate.GrantPeer{ServiceID: peer.ServiceID, InstanceID: peer.InstanceID,
			SPKI: hex.EncodeToString(peer.SPKI[:]), CertificateSerial: peer.Certificate.SerialNumber.Text(16)}
		return r.control.AuthenticateDeploymentGrant(ctx, credential, identity)
	}, func(ctx context.Context, tlsState tls.ConnectionState, credential string, reg v1.Register) (v1.RegisterAck, error) {
		var err error
		binding, err = r.admission.admitTransport(ctx, tlsState, ip, []byte(credential), reg, registry.WSS, policy, true)
		if err != nil {
			var refused *quiccontrol.Rejection
			if errors.As(err, &refused) {
				err = &wss.Rejection{Nack: refused.Nack}
			}
			return v1.RegisterAck{}, err
		}
		_, err = r.Routes().BindTransport(binding.Session, reg, registry.WSS)
		return binding.Ack, err
	})
	stop()
	cancel()
	if releaseRegistration != nil {
		releaseRegistration()
		releaseRegistration = nil
	}
	if err != nil {
		return
	}
	defer carrier.Close()
	mux, err := wss.NewMux(carrier, sessionstate.Gateway, binding.SecurityDeadline, nil)
	if err != nil {
		return
	}
	defer mux.Wait()
	defer mux.Close()
	bound := &WSSSession{mux: mux, handle: binding.Session, routes: r.Routes()}
	r.mu.Lock()
	if r.stopping || r.draining {
		r.mu.Unlock()
		return
	}
	r.finishHandshakeLocked(ticket)
	r.wssSessions[binding.Session] = bound
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.wssSessions, binding.Session)
		r.mu.Unlock()
	}()
	bound.serve(r.ctx, binding)
}

func (s *WSSSession) serve(ctx context.Context, binding Binding) {
	renew := time.NewTicker(binding.Renewal.Interval)
	defer renew.Stop()
	readiness := time.NewTicker(50 * time.Millisecond)
	defer readiness.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.mux.Done():
			return
		case id := <-s.mux.UnregisterRequests():
			binding.Release()
			_ = s.mux.ConfirmExcluded(id)
			return
		case <-readiness.C:
			phase := s.mux.Snapshot().Phase
			if phase == sessionstate.Draining {
				if s.routes.Drain(s.handle) != nil {
					return
				}
			} else if err := s.routes.SetReady(s.handle, phase == sessionstate.Ready); err != nil {
				// A concurrent ingress can publish drain after this snapshot.
				if !errors.Is(err, registry.ErrConflict) || s.mux.Snapshot().Phase != sessionstate.Draining {
					return
				}
			}
		case <-renew.C:
			attempt, cancel := context.WithTimeout(ctx, binding.Renewal.Timeout)
			lease, err := binding.RenewSecurity(attempt)
			cancel()
			if err != nil || s.mux.RenewSecurity(lease.Ready, lease.Deadline) != nil {
				s.mux.Revoke()
				return
			}
		}
	}
}
