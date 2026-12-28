//go:build outgate_acceptance

package quictunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/replay"
	"github.com/solodyagin/outgate-sdk/sessionstate"
	"github.com/solodyagin/outgate-sdk/transport/quiccontrol"
	"github.com/solodyagin/outgate-sdk/transport/quicsession"
	"github.com/solodyagin/outgate-sdk/transport/wss"
	"github.com/solodyagin/outgate/internal/registry"
)

func TestMixedTransportRoundRobinAndSlowWSS(t *testing.T) {
	testMixedTransport(t, nil)
}

func testMixedTransport(t *testing.T, reconnect *mixedWSSPeer) {
	t.Helper()
	fixtures := runtimeFixtures(t, time.Hour, 2)
	native, ws := fixtures[0], fixtures[1]
	policy := &native.config.Admission.Policy
	policy.Capabilities = append(policy.Capabilities, v1.QUICQuiescentFenceCapability)
	policy.RequiredCapabilities = append(policy.RequiredCapabilities, v1.QUICQuiescentFenceCapability)
	native.reg.Capabilities = append(slices.Clone(native.reg.Capabilities), v1.QUICQuiescentFenceCapability)
	native.reg.RequiredCapabilities = append(slices.Clone(native.reg.RequiredCapabilities), v1.QUICQuiescentFenceCapability)
	policy.Readiness.IntervalMS, policy.Readiness.TimeoutMS, policy.Readiness.SuccessThreshold = 200, 150, 1
	policy.Timeouts.StatusIntervalMS, policy.Timeouts.StatusStaleMS = 250, 3000
	// Leave enough shared buffer per stream for WSS to use the full initial window.
	policy.Limits.MaxInflight = 16
	window := policy.Limits.InitialWindowBytes

	start := time.Now()
	r, packet, _ := startRuntime(t, native)
	https := httptest.NewUnstartedServer(http.HandlerFunc(r.ServeWSS))
	if reconnect != nil {
		reconnect.observe(https, r.ServeWSS)
	}
	https.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{native.config.Certificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: native.config.ClientRoots,
	}
	https.StartTLS()
	defer https.Close()

	probe := func(context.Context) error { return nil }
	nativeConn, nativeCarrier, nativeAck := runtimeRegister(t, native, packet)
	quicService, err := quicsession.NewService(nativeCarrier, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "quic")
	}), quicsession.Options{SecurityReady: true, SecurityDeadline: time.Now().Add(5 * time.Minute), ReadinessCheck: probe})
	must(t, err)
	defer func() {
		_ = nativeConn.CloseWithError(quiccontrol.CodeNormal, "test_complete")
		await(t, quicService.Done())
	}()

	const event = "data: wss\n\n"
	buffered := make(chan struct{})
	slowWrite := make(chan error, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Query().Get("mode") {
		case "slow":
			chunk := make([]byte, window)
			if _, err := w.Write(chunk); err != nil {
				slowWrite <- err
				return
			}
			close(buffered)
			_, err := w.Write(make([]byte, 3*window))
			slowWrite <- err
		case "sse":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, event)
			w.(http.Flusher).Flush()
			<-req.Context().Done()
		default:
			_, _ = io.WriteString(w, "wss")
		}
	})

	connect, stopConnect := context.WithTimeout(t.Context(), 5*time.Second)
	carrier, err := wss.Dial(connect, "wss"+strings.TrimPrefix(https.URL, "https")+"/tunnel", ws.client, ws.credential, ws.reg)
	stopConnect()
	must(t, err)
	defer carrier.Close()
	_, wsAck := carrier.Registration()
	mux, err := wss.NewMux(carrier, sessionstate.Service, time.Now().Add(5*time.Second), handler)
	must(t, err)
	defer mux.Wait()
	defer mux.Close()

	const interval = 250 * time.Millisecond
	controlDone := make(chan error, 1)
	go func() {
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-mux.Done():
				controlDone <- nil
				return
			case <-tick.C:
				if err := mux.RenewSecurity(true, time.Now().Add(5*time.Second)); err != nil {
					controlDone <- err
					return
				}
				if err := mux.Probe(t.Context(), probe); err != nil {
					controlDone <- err
					return
				}
				if err := mux.PublishStatus(); err != nil {
					controlDone <- err
					return
				}
			}
		}
	}()

	path := native.reg.Paths[0]
	if nativeAck.ReadyNotBefore != wsAck.ReadyNotBefore {
		t.Fatal("QUIC and WSS negotiated different recovery barriers")
	}
	if err := r.ActivateProvisioned(t.Context(), native.reg.ServiceID, path); !errors.Is(err, registry.ErrConflict) {
		t.Fatal("route activated before replay recovery", err)
	}

	ready, cancelReady := context.WithTimeout(t.Context(), replay.RecoveryBarrier+20*time.Second)
	defer cancelReady()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		_, nativeErr := r.Routes().OutgoingRole(native.reg.ServiceID, native.reg.InstanceID, native.reg.Version)
		_, wsErr := r.Routes().OutgoingRole(ws.reg.ServiceID, ws.reg.InstanceID, ws.reg.Version)
		if nativeErr == nil && wsErr == nil {
			break
		}
		select {
		case err := <-controlDone:
			t.Fatal("WSS control loop stopped before readiness", err)
		case <-quicService.Done():
			t.Fatal("QUIC service stopped before readiness", quicService.Err())
		case <-ready.Done():
			t.Fatal("replicas did not both become ready", nativeErr, wsErr)
		case <-tick.C:
		}
	}
	if time.Since(start) < replay.RecoveryBarrier {
		t.Fatal("replicas became routable before replay recovery")
	}
	must(t, r.ActivateProvisioned(t.Context(), native.reg.ServiceID, path))
	t.Log("both replicas ready after replay recovery")

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	request := func(ctx context.Context, suffix string) (*http.Response, *registry.Session) {
		t.Helper()
		uri := path + suffix
		decision := r.Routes().Lookup(uri, "", nil)
		if decision.Session == nil {
			t.Fatalf("no replica selected for %s: %+v", uri, decision)
		}
		must(t, r.Routes().CanDispatchRoute(decision, uri))
		transport, err := r.Resolve(decision.Session)
		must(t, err)
		if transport.Handle() != decision.Session {
			t.Fatal("resolved a different session")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://public.example.test"+uri, nil)
		must(t, err)
		response, err := transport.RoundTrip(req)
		must(t, err)
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			t.Fatal("unexpected response status", response.StatusCode)
		}
		return response, decision.Session
	}
	readHTTP := func(response *http.Response, session *registry.Session) registry.Transport {
		t.Helper()
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 16))
		must(t, err)
		transport := session.Instance().Transport
		if string(body) != string(transport) {
			t.Fatalf("%s route reached %q handler", transport, body)
		}
		return transport
	}

	first := readHTTP(request(ctx, ""))
	second := readHTTP(request(ctx, ""))
	if first == second {
		t.Fatal("mixed round robin selected the same transport twice", first)
	}
	for i := 0; i < 2; i++ {
		if readHTTP(request(ctx, "")) != first || readHTTP(request(ctx, "")) != second {
			t.Fatal("mixed round robin did not alternate consistently")
		}
	}
	if first == registry.QUIC {
		readHTTP(request(ctx, ""))
	}

	slowCtx, cancelSlow := context.WithCancel(ctx)
	defer cancelSlow()
	slow, slowSession := request(slowCtx, "?mode=slow")
	defer slow.Body.Close()
	if slowSession.Instance().Transport != registry.WSS {
		t.Fatal("slow response did not use WSS")
	}
	select {
	case <-buffered:
	case err := <-slowWrite:
		t.Fatal("slow response ended before filling its initial window", err)
	case <-ctx.Done():
		t.Fatal("slow response did not fill its initial window", ctx.Err())
	}
	bound, err := r.Resolve(slowSession)
	must(t, err)
	wsBound, ok := bound.(*WSSSession)
	if !ok {
		t.Fatal("WSS route resolved a different transport")
	}
	sequence := wsBound.mux.Snapshot().Sequence

	if readHTTP(request(ctx, "")) != registry.QUIC {
		t.Fatal("QUIC did not serve a request alongside the slow WSS response")
	}
	sseCtx, cancelSSE := context.WithCancel(ctx)
	defer cancelSSE()
	sse, sseSession := request(sseCtx, "?mode=sse")
	defer sse.Body.Close()
	if sseSession != slowSession || sse.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("sibling SSE did not reach the same WSS session")
	}
	data := make([]byte, len(event))
	_, err = io.ReadFull(sse.Body, data)
	must(t, err)
	if string(data) != event {
		t.Fatalf("unexpected SSE event %q", data)
	}
	eventually(t, func() bool {
		snapshot := wsBound.mux.Snapshot()
		return snapshot.Phase == sessionstate.Ready && snapshot.Sequence > sequence
	})
	select {
	case err := <-slowWrite:
		t.Fatal("large response exhausted its credit but write returned before cancellation", err)
	default:
	}
	cancelSlow()
	if err := await(t, slowWrite); err == nil {
		t.Fatal("cancelled response write succeeded")
	}
	// The SSE stream retains its own lease after cancellation of the slow stream.
	eventually(t, func() bool { return mux.Snapshot().Streams.Active == 1 })
	cancelSSE()
	eventually(t, func() bool { return mux.Snapshot().Streams.Active == 0 })

	must(t, mux.Close())
	await(t, controlDone)
	eventually(t, func() bool {
		_, err := r.Resolve(slowSession)
		return errors.Is(err, ErrRuntimeClosed) && r.Stats().Connections == 1
	})
	for i := 0; i < 3; i++ {
		if readHTTP(request(ctx, "")) != registry.QUIC {
			t.Fatal("route did not remain available over QUIC after WSS disconnect")
		}
	}
	if reconnect != nil {
		reconnect.check(t, r, ws, slowSession, "wss"+strings.TrimPrefix(https.URL, "https")+"/tunnel", request, readHTTP)
	}
}
