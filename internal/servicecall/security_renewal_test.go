package servicecall

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/resourcebudget"
)

func renewalPool(t *testing.T, maxActive int) *SecurityRenewal {
	t.Helper()
	p, err := NewSecurityRenewal(RenewalOptions{MaxActive: maxActive, Interval: 20 * time.Millisecond, Timeout: 100 * time.Millisecond})
	must(t, err)
	return p
}

func TestSecurityRenewalPoolValidationAndSaturation(t *testing.T) {
	for _, options := range []RenewalOptions{{}, {MaxActive: -1}, {MaxActive: 1000001}, {MaxActive: 1, Interval: -1}, {MaxActive: 1, Interval: 2 * time.Second}, {MaxActive: 1, Timeout: -1}, {MaxActive: 1, Timeout: 2 * time.Second}} {
		if _, err := NewSecurityRenewal(options); !errors.Is(err, ErrConfig) {
			t.Fatal(options, err)
		}
	}
	p := renewalPool(t, 4)
	var slotsMu sync.Mutex
	var slots []*renewalSlot
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			s, err := p.acquire()
			if err == nil {
				slotsMu.Lock()
				slots = append(slots, s)
				slotsMu.Unlock()
			} else if !errors.Is(err, ErrRateLimited) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(slots) != 4 || p.Active() != 4 {
		t.Fatal("pool cap", len(slots), p.Active())
	}
	for _, slot := range slots {
		for range 2 {
			wg.Go(slot.Release)
		}
	}
	wg.Wait()
	if p.Active() != 0 {
		t.Fatal("pool leak", p.Active())
	}
	for _, tc := range []struct {
		pool  *SecurityRenewal
		check bool
	}{{&SecurityRenewal{}, true}, {p, false}, {nil, true}} {
		f := testFixture(t)
		f.config.Renewal = tc.pool
		if tc.check {
			f.config.RenewSecurity = func(context.Context, Call, delivery.Key, registry.Decision, Recipient) (time.Time, error) {
				return time.Now().Add(time.Second), nil
			}
		}
		if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
			t.Fatal("missing explicit authority", err)
		}
	}
}

func TestSecurityRenewalBlockedCheckerExpiresAndCannotRevive(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var checks atomic.Int32
	s := startExchangeSecurity(ctx, time.Now().Add(time.Second), RenewalOptions{Interval: 10 * time.Millisecond, Timeout: 40 * time.Millisecond}, cancel, func(ctx context.Context) (time.Time, error) {
		checks.Add(1)
		close(entered)
		<-release
		return time.Now().Add(time.Second), nil
	})
	<-entered
	select {
	case <-ctx.Done():
	case <-time.After(300 * time.Millisecond):
		t.Fatal("blocked checker bypassed independent timeout")
	}
	if !errors.Is(context.Cause(ctx), errSecurityLease) {
		t.Fatal(context.Cause(ctx))
	}
	stopped := make(chan struct{})
	go func() { s.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("abandoned checker")
	case <-time.After(10 * time.Millisecond):
	}
	if checks.Load() != 1 {
		t.Fatal("replacement checker", checks.Load())
	}
	unblock()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("checker not joined")
	}
	if s.replace(time.Now().Add(time.Second)) {
		t.Fatal("expired lease revived")
	}
}

func TestSecurityRenewalRejectsInvalidAndExpiredLeases(t *testing.T) {
	for _, kind := range []string{"zero", "past", "too-long", "error", "initial-expired"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			initial := time.Now().Add(200 * time.Millisecond)
			if kind == "initial-expired" {
				initial = time.Now().Add(-time.Millisecond)
			}
			var checks atomic.Int32
			s := startExchangeSecurity(ctx, initial, RenewalOptions{Interval: time.Millisecond, Timeout: time.Second}, cancel, func(context.Context) (time.Time, error) {
				checks.Add(1)
				switch kind {
				case "zero":
					return time.Time{}, nil
				case "past":
					return time.Now().Add(-time.Second), nil
				case "too-long":
					return time.Now().Add(6 * time.Second), nil
				case "error":
					return time.Time{}, ErrForbidden
				}
				return time.Now().Add(time.Second), nil
			})
			defer s.Stop()
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
				t.Fatal("invalid authority accepted")
			}
			if kind == "initial-expired" && checks.Load() != 0 {
				t.Fatal("expired authority checked again")
			}
		})
	}
}

// Real durable grant/policy/key rechecks, and real external mTLS. The transport
// is controlled: the SDK recipient's independent five-second boundary is not
// bypassed or claimed as implemented here.
func TestRenewableSignedSSEOutlivesAdmission(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP1", true: "HTTP2"}[h2], func(t *testing.T) {
			t.Parallel()
			s := newStateFixture(t, CallerLimit{PerSecond: 1, Burst: 1})
			p := renewalPool(t, 1)
			config := s.f.config
			config.Authenticate, config.Authorize = nil, nil
			config.Renewal = p
			config.Requests = requestPool(t, 1, 1)
			var err error
			config.Streams, err = resourcebudget.NewStreams(resourcebudget.StreamLimits{Total: 1, PerSession: 1})
			must(t, err)
			var resolutions atomic.Int32
			config.Resolve = func(_ context.Context, _ registry.Decision) (Recipient, error) {
				resolutions.Add(1)
				return Recipient{Key: s.f.recipient, Transport: transport{handle: s.f.selected, send: func(r *http.Request) (*http.Response, error) {
					s.f.calls.Add(1)
					_, err := io.Copy(io.Discard, r.Body)
					_ = r.Body.Close()
					if err != nil {
						return nil, err
					}
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1, Body: &pacedBody{ctx: r.Context(), delay: time.Second, remaining: 6}}, nil
				}}}, nil
			}
			s.config, err = BindStateAdmission(config, s.state)
			must(t, err)
			serverConfig, err := NewServer(s.config)
			must(t, err)
			server := httptest.NewUnstartedServer(serverConfig.Handler)
			server.Config.ConnContext = serverConfig.ConnContext
			server.TLS = serverConfig.TLSConfig
			server.EnableHTTP2 = h2
			server.StartTLS()
			defer server.Close()
			tr := &http.Transport{TLSClientConfig: s.f.clientTLS, ForceAttemptHTTP2: h2}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
			response, err := client.Do(s.request(t, server.URL, publicURI))
			must(t, err)
			defer response.Body.Close()
			if response.StatusCode != 200 || h2 && response.ProtoMajor != 2 {
				t.Fatal(response.StatusCode, response.Proto)
			}
			body, err := io.ReadAll(response.Body)
			must(t, err)
			if len(body) != 6*len("data: tick\n\n") {
				t.Fatal("lease or native deadline truncated SSE", len(body))
			}
			if s.f.replay.count() != 1 || s.f.calls.Load() != 1 || resolutions.Load() != 1 {
				t.Fatal("renewal repeated business admission", s.f.replay.count(), s.f.calls.Load(), resolutions.Load())
			}
			deadline := time.Now().Add(time.Second)
			for p.Active() != 0 || config.Streams.Stats().Streams != 0 {
				if time.Now().After(deadline) {
					t.Fatal("owners not released", p.Active(), config.Streams.Stats())
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

func TestDurableRenewalCurrentAuthority(t *testing.T) {
	for _, change := range []string{"grant-revoke", "call-key", "recipient-key", "policy", "key-health", "store-closed"} {
		t.Run(change, func(t *testing.T) {
			s := newStateFixture(t, CallerLimit{PerSecond: 1, Burst: 1})
			admission := &stateAdmission{config: s.state}
			cert := s.f.clientTLS.Certificates[0].Leaf
			call := Call{Peer: Peer{ServiceID: callerID, InstanceID: "sender-1", Certificate: cert, SPKI: sha256.Sum256(cert.RawSubjectPublicKeyInfo)}, GrantID: s.grant.GrantID, Target: targetID, Method: "POST", Path: "/api/items", RawURI: publicURI, KeyID: s.f.call.ID}
			route := s.f.config.Routes.Lookup(publicURI, targetID, nil)
			recipient := Recipient{Key: s.f.recipient, Transport: transport{handle: s.f.selected}}
			// No caller bucket map exists in admission: renewal must not charge it.
			for range 3 {
				until, err := admission.renew(t.Context(), call, s.f.call, route, recipient)
				must(t, err)
				if !time.Now().Before(until) || until.After(time.Now().Add(5*time.Second)) {
					t.Fatal("invalid fresh lease", until)
				}
			}
			switch change {
			case "grant-revoke":
				change := stateChange(t, s.store)
				_, err := s.store.Revoke(t.Context(), controlstate.Command{OperationID: change.OperationID, Actor: change.Actor, ExpectedRevision: change.ExpectedRevision, Reason: change.Reason, Target: controlstate.Target{Kind: "grant_id", ServiceID: callerID, Value: s.grant.GrantID}})
				must(t, err)
			case "call-key", "recipient-key":
				leg := httpsig.Call
				if change == "recipient-key" {
					leg = httpsig.Gateway
				}
				s.keysMu.Lock()
				current := s.keys[leg]
				current.Key.Secret = append([]byte(nil), current.Key.Secret...)
				current.Key.Secret[0] ^= 1
				s.keys[leg] = current
				s.keysMu.Unlock()
			case "policy":
				rules := stateRules()
				rules.Policies[0].Methods = []string{"GET"}
				_, err := s.store.ReplaceAccess(t.Context(), stateChange(t, s.store), rules)
				must(t, err)
			case "key-health":
				admission.config.Keys = func(context.Context, string, string, string) (AcceptedKey, error) {
					return AcceptedKey{}, controlstate.ErrUnavailable
				}
			case "store-closed":
				must(t, s.store.Close())
			}
			if _, err := admission.renew(t.Context(), call, s.f.call, route, recipient); err == nil {
				t.Fatal("stale authority accepted", change)
			}
			if s.f.replay.count() != 0 || s.resolveCalls.Load() != 0 || s.f.calls.Load() != 0 {
				t.Fatal("renewal performed business admission")
			}
		})
	}
}

func TestRenewalTimeoutClosesIOButRetainsRuntimeOwner(t *testing.T) {
	for _, tc := range []struct {
		name     string
		h2, hard bool
	}{{name: "HTTP1"}, {name: "HTTP2", h2: true}, {name: "HTTP1-hard", hard: true}, {name: "HTTP2-hard", h2: true, hard: true}} {
		h2 := tc.h2
		t.Run(tc.name, func(t *testing.T) {
			f := testFixture(t)
			p := renewalPool(t, 1)
			f.config.Renewal = p
			if tc.hard {
				f.config.HTTP.RequestTimeout = 70 * time.Millisecond
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			f.config.RenewSecurity = func(ctx context.Context, _ Call, _ delivery.Key, _ registry.Decision, _ Recipient) (time.Time, error) {
				close(entered)
				<-release
				return time.Now().Add(time.Second), nil
			}
			customTransport(f, func(r *http.Request) (*http.Response, error) {
				_, err := io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1, Body: &pacedBody{ctx: r.Context(), delay: time.Second, remaining: 10}}, nil
			})
			var servers []*httptest.Server
			defer func() {
				unblock()
				for _, s := range servers {
					s.Close()
				}
			}()
			start := func() (string, *http.Client, *httptest.Server) {
				configured, err := NewServer(f.config)
				must(t, err)
				server := httptest.NewUnstartedServer(configured.Handler)
				server.Config.ConnContext = configured.ConnContext
				server.TLS = configured.TLSConfig
				server.EnableHTTP2 = h2
				server.StartTLS()
				servers = append(servers, server)
				tr := &http.Transport{TLSClientConfig: f.clientTLS, ForceAttemptHTTP2: h2}
				t.Cleanup(tr.CloseIdleConnections)
				return server.URL, &http.Client{Transport: tr, Timeout: 2 * time.Second}, server
			}
			address, client, server := start()
			response, err := client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
			must(t, err)
			defer response.Body.Close()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("checker not started")
			}
			// The response must end while the callback remains blocked, on both HTTP
			// versions. Merely setting an idle HTTP/1 write deadline does not close I/O.
			ended := make(chan error, 1)
			go func() { _, err := io.ReadAll(response.Body); ended <- err }()
			select {
			case err := <-ended:
				if err == nil {
					t.Fatal("revoked stream completed normally")
				}
			case <-time.After(time.Second):
				t.Fatal("native I/O waited for blocked checker")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			var storeClosed atomic.Bool
			runtime := &SQLiteRuntime{server: server.Config, handlers: server.Config.Handler.(*ingressHandler).owners, store: closeRenewalStore{closed: &storeClosed}}
			if err := runtime.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("shutdown abandoned live checker", err)
			}
			if p.Active() != 1 {
				t.Fatal("checker released pool slot")
			}
			otherAddress, otherClient, _ := start()
			rejected, err := otherClient.Do(signedRequest(t, otherAddress, publicURI, callerID, 0, f.call))
			must(t, err)
			_ = rejected.Body.Close()
			if rejected.StatusCode != 429 || rejected.Header.Get("Retry-After") != "1" || f.replay.count() != 1 {
				t.Fatal("saturation after replay", rejected.StatusCode, f.replay.count())
			}
			unblock()
			waitCtx, stop := context.WithTimeout(t.Context(), time.Second)
			defer stop()
			must(t, runtime.Shutdown(waitCtx))
			if p.Active() != 0 {
				t.Fatal("pool slot leaked", p.Active())
			}
		})
	}
}

type closeRenewalStore struct{ closed *atomic.Bool }

func (s closeRenewalStore) Close() error { s.closed.Store(true); return nil }

func TestRenewableExchangeHardDeadlines(t *testing.T) {
	for _, bound := range []string{"recipient", "overall", "parent"} {
		t.Run(bound, func(t *testing.T) {
			f := testFixture(t)
			f.config.Renewal = renewalPool(t, 1)
			var checks atomic.Int32
			f.config.RenewSecurity = func(context.Context, Call, delivery.Key, registry.Decision, Recipient) (time.Time, error) {
				checks.Add(1)
				return time.Now().Add(time.Second), nil
			}
			if bound == "overall" {
				f.config.HTTP.RequestTimeout = 200 * time.Millisecond
			}
			deadline := time.Now().Add(200 * time.Millisecond)
			f.config.Resolve = func(_ context.Context, _ registry.Decision) (Recipient, error) {
				recipient := Recipient{Key: f.recipient, Transport: transport{handle: f.selected, send: func(r *http.Request) (*http.Response, error) {
					_ = r.Body.Close()
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1, Body: &pacedBody{ctx: r.Context(), delay: time.Second, remaining: 10}}, nil
				}}}
				if bound == "recipient" {
					recipient.ValidUntil = deadline
				}
				return recipient, nil
			}
			configured, err := NewServer(f.config)
			must(t, err)
			server := httptest.NewUnstartedServer(configured.Handler)
			server.Config.ConnContext = configured.ConnContext
			server.TLS = configured.TLSConfig
			server.StartTLS()
			defer server.Close()
			tr := &http.Transport{TLSClientConfig: f.clientTLS}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
			request := signedRequest(t, server.URL, publicURI, callerID, 0, f.call)
			if bound == "parent" {
				ctx, cancel := context.WithDeadline(request.Context(), deadline)
				defer cancel()
				request = request.WithContext(ctx)
			}
			response, err := client.Do(request)
			must(t, err)
			defer response.Body.Close()
			_, err = io.ReadAll(response.Body)
			if err == nil || checks.Load() == 0 {
				t.Fatal("hard deadline extended", err, checks.Load())
			}
			if time.Now().After(deadline.Add(time.Second)) {
				t.Fatal("hard expiry delayed")
			}
		})
	}
}

func TestDurableRenewalRevocationClosesEstablishedSSE(t *testing.T) {
	s := newStateFixture(t, CallerLimit{PerSecond: 100, Burst: 100})
	s.config.Renewal = renewalPool(t, 1)
	admission := &stateAdmission{config: s.state}
	s.config.RenewSecurity = admission.renew
	s.config.Resolve = func(_ context.Context, _ registry.Decision) (Recipient, error) {
		s.resolveCalls.Add(1)
		return Recipient{Key: s.f.recipient, Transport: transport{handle: s.f.selected, send: func(r *http.Request) (*http.Response, error) {
			s.f.calls.Add(1)
			_ = r.Body.Close()
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1, Body: &pacedBody{ctx: r.Context(), delay: time.Second, remaining: 20}}, nil
		}}}, nil
	}
	configured, err := NewServer(s.config)
	must(t, err)
	server := httptest.NewUnstartedServer(configured.Handler)
	server.Config.ConnContext = configured.ConnContext
	server.TLS = configured.TLSConfig
	server.StartTLS()
	defer server.Close()
	tr := &http.Transport{TLSClientConfig: s.f.clientTLS}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	response, err := client.Do(s.request(t, server.URL, publicURI))
	must(t, err)
	defer response.Body.Close()
	change := stateChange(t, s.store)
	_, err = s.store.Revoke(t.Context(), controlstate.Command{OperationID: change.OperationID, Actor: change.Actor, ExpectedRevision: change.ExpectedRevision, Reason: change.Reason, Target: controlstate.Target{Kind: "grant_id", ServiceID: callerID, Value: s.grant.GrantID}})
	must(t, err)
	_, err = io.ReadAll(response.Body)
	if err == nil {
		t.Fatal("revoked SSE completed normally")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	must(t, ShutdownServer(ctx, server.Config))
	if s.f.replay.count() != 1 || s.f.calls.Load() != 1 || s.resolveCalls.Load() != 1 || s.config.Renewal.Active() != 0 {
		t.Fatal("revocation retried or lost ownership")
	}
}

func TestDurableRenewalUserAuthority(t *testing.T) {
	s := newStateFixture(t, CallerLimit{PerSecond: 1, Burst: 1})
	rules := stateRules()
	rules.Policies[0].AllowUserContext = true
	_, err := s.store.ReplaceAccess(t.Context(), stateChange(t, s.store), rules)
	must(t, err)
	cert := s.f.clientTLS.Certificates[0].Leaf
	user := delegation.Identity{Issuer: "https://issuer.test", Subject: "user", Actor: callerID, Target: targetID, SessionID: "sid", TokenID: "jti", ExpiresAt: time.Now().Add(time.Second)}
	call := Call{Peer: Peer{ServiceID: callerID, InstanceID: "sender-1", Certificate: cert, SPKI: sha256.Sum256(cert.RawSubjectPublicKeyInfo)}, GrantID: s.grant.GrantID, Target: targetID, Method: "POST", Path: "/api/items", RawURI: publicURI, KeyID: s.f.call.ID, HasUser: true, User: user}
	route := s.f.config.Routes.Lookup(publicURI, targetID, nil)
	recipient := Recipient{Key: s.f.recipient, Transport: transport{handle: s.f.selected}}
	admission := &stateAdmission{config: s.state}
	admission.config.CheckUser = func(_ context.Context, identity delegation.Identity) (time.Time, error) {
		if identity != user {
			t.Error("user authority changed")
		}
		return time.Now().Add(5 * time.Second), nil
	}
	until, err := admission.renew(t.Context(), call, s.f.call, route, recipient)
	must(t, err)
	if !until.Equal(user.ExpiresAt) {
		t.Fatal("assertion expiry extended", until)
	}
	for _, kind := range []string{"revoked", "stale", "missing", "expired-assertion"} {
		t.Run(kind, func(t *testing.T) {
			switch kind {
			case "revoked":
				admission.config.CheckUser = func(context.Context, delegation.Identity) (time.Time, error) {
					return time.Time{}, controlstate.ErrDenied
				}
			case "stale":
				admission.config.CheckUser = func(context.Context, delegation.Identity) (time.Time, error) {
					return time.Now().Add(-time.Second), nil
				}
			case "missing":
				admission.config.CheckUser = nil
			case "expired-assertion":
				call.User.ExpiresAt = time.Now().Add(-time.Second)
				admission.config.CheckUser = func(context.Context, delegation.Identity) (time.Time, error) { return time.Now().Add(time.Second), nil }
			}
			if _, err := admission.renew(t.Context(), call, s.f.call, route, recipient); err == nil {
				t.Fatal("user dependency failed open", kind)
			}
		})
	}
}

func TestRenewableExchangeHTTPTimeoutStatus(t *testing.T) {
	f := testFixture(t)
	f.config.Renewal = renewalPool(t, 1)
	f.config.HTTP.RequestTimeout = 80 * time.Millisecond
	f.config.RenewSecurity = func(context.Context, Call, delivery.Key, registry.Decision, Recipient) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}
	customTransport(f, func(r *http.Request) (*http.Response, error) {
		_ = r.Body.Close()
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	configured, err := NewServer(f.config)
	must(t, err)
	server := httptest.NewUnstartedServer(configured.Handler)
	server.Config.ConnContext = configured.ConnContext
	server.TLS = configured.TLSConfig
	server.StartTLS()
	defer server.Close()
	tr := &http.Transport{TLSClientConfig: f.clientTLS}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	response, err := client.Do(signedRequest(t, server.URL, publicURI, callerID, 0, f.call))
	must(t, err)
	defer response.Body.Close()
	if response.StatusCode != http.StatusGatewayTimeout {
		t.Fatal("renewal masked HTTP timeout", response.StatusCode)
	}
}

func TestRenewalHTTP2RevocationIsolatesSiblingStream(t *testing.T) {
	f := testFixture(t)
	f.config.Renewal = renewalPool(t, 2)
	var revoke atomic.Bool
	firstURI := publicURI + "&stream=first"
	f.config.RenewSecurity = func(_ context.Context, call Call, _ delivery.Key, _ registry.Decision, _ Recipient) (time.Time, error) {
		if call.RawURI == firstURI && revoke.Load() {
			return time.Time{}, ErrForbidden
		}
		return time.Now().Add(time.Second), nil
	}
	customTransport(f, func(r *http.Request) (*http.Response, error) {
		_ = r.Body.Close()
		remaining := 3
		if r.URL.RequestURI() == firstURI {
			remaining = 100
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1, Body: &pacedBody{ctx: r.Context(), delay: 100 * time.Millisecond, remaining: remaining}}, nil
	})
	configured, err := NewServer(f.config)
	must(t, err)
	server := httptest.NewUnstartedServer(configured.Handler)
	server.Config.ConnContext = configured.ConnContext
	server.TLS = configured.TLSConfig
	server.EnableHTTP2 = true
	var connections atomic.Int32
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	tr := &http.Transport{TLSClientConfig: f.clientTLS, ForceAttemptHTTP2: true, MaxConnsPerHost: 1}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	first, err := client.Do(signedRequest(t, server.URL, firstURI, callerID, 0, f.call))
	must(t, err)
	defer first.Body.Close()
	second, err := client.Do(signedRequest(t, server.URL, publicURI, callerID, 0, f.call))
	must(t, err)
	defer second.Body.Close()
	if first.ProtoMajor != 2 || second.ProtoMajor != 2 || connections.Load() != 1 {
		t.Fatal("test did not share HTTP/2 connection")
	}
	revoke.Store(true)
	if _, err := io.ReadAll(first.Body); err == nil {
		t.Fatal("revoked stream not aborted")
	}
	body, err := io.ReadAll(second.Body)
	must(t, err)
	if len(body) != 3*len("data: tick\n\n") || connections.Load() != 1 {
		t.Fatal("revocation affected sibling", len(body), connections.Load())
	}
}
