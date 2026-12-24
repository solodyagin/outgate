package deployment

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/transport/quictunnel"
)

// RunIngress owns the public HTTPS, service HTTPS and QUIC component lifecycle.
// It opens existing provisioned stores only. This is a composition API, not a
// complete production launcher: the caller must supply authorities in base and
// account for settings outside SharedIngressPlan before calling it.
// On return all handlers have stopped and the owned sources have been closed.
// A provider that ignores cancellation can therefore delay return.
func (p *SharedIngressPlan) RunIngress(ctx context.Context, base gateway.Config) error {
	if ctx == nil || p == nil || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrProfile
	}
	quicAddr, serviceAddr, err := p.Addresses()
	if err != nil {
		return err
	}
	runtime, sources, err := p.Open(ctx, base)
	if err != nil {
		return err
	}
	// Sources remain live through actual cleanup, including failed startup.
	defer sources.Close()
	defer runtime.Shutdown(context.Background())
	public, err := OpenPublicFrontend(ctx, p.document, runtime)
	if err != nil {
		return err
	}
	var listen net.ListenConfig
	service, err := listen.Listen(ctx, "tcp", serviceAddr)
	if err != nil {
		return err
	}
	defer service.Close()
	packet, err := listen.ListenPacket(ctx, "udp", quicAddr)
	if err != nil {
		return err
	}
	defer packet.Close()
	frontend, err := listen.Listen(ctx, "tcp", public.Addr)
	if err != nil {
		return err
	}
	defer frontend.Close()
	return serveIngress(ctx, runtime, public, service, packet, frontend, nil)
}

type ingressRuntime interface {
	Serve(net.Listener, net.PacketConn) error
	GracefulShutdown(context.Context) error
	Shutdown(context.Context) error
}

// All sockets are bound before either server starts. Stop public traffic first;
// it may still be using a QUIC session owned by the shared runtime.
func serveIngress(ctx context.Context, runtime ingressRuntime, public *http.Server, service net.Listener, packet net.PacketConn, frontend net.Listener, beforeRuntimeShutdown func()) error {
	requests, cancelRequests := context.WithCancel(context.Background())
	defer cancelRequests()
	var handlers sync.WaitGroup
	var mu sync.Mutex
	stopping := false
	handler := public.Handler
	public.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if stopping {
			mu.Unlock()
			http.Error(w, "gateway stopping", http.StatusServiceUnavailable)
			return
		}
		handlers.Add(1)
		mu.Unlock()
		defer handlers.Done()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stop := context.AfterFunc(requests, cancel)
		defer stop()
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
	type result struct {
		public bool
		err    error
	}
	results := make(chan result, 2)
	go func() { results <- result{false, runtime.Serve(service, packet)} }()
	go func() { results <- result{true, public.ServeTLS(frontend, "", "")} }()
	var first *result
	select {
	case <-ctx.Done():
	case r := <-results:
		first = &r
	}
	grace, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mu.Lock()
	stopping = true
	mu.Unlock()
	// net/http no longer owns hijacked connections. Keep authority feeds and
	// reverse QUIC alive until every tracked public request finishes or the
	// shared grace expires. New public requests see the closed admission gate.
	publicDone := make(chan struct{})
	go func() { handlers.Wait(); close(publicDone) }()
	select {
	case <-publicDone:
	case <-grace.Done():
	}
	var publicErr error
	if grace.Err() == nil {
		publicErr = public.Shutdown(grace)
	}
	cancelRequests()
	if grace.Err() != nil || publicErr != nil {
		_ = public.Close()
	}
	<-publicDone
	if beforeRuntimeShutdown != nil {
		beforeRuntimeShutdown()
	}
	var runtimeErr error
	if grace.Err() == nil {
		runtimeErr = runtime.GracefulShutdown(grace)
	}
	// Caller deadlines do not prove actual cleanup. Join the owner before the
	// borrowed key sources can be closed by RunIngress's defers.
	cleanupErr := runtime.Shutdown(context.Background())
	var serveErr error
	collect := func(r result) {
		if r.err == nil {
			return
		}
		if errors.Is(r.err, http.ErrServerClosed) || !r.public && (errors.Is(r.err, quictunnel.ErrRuntimeClosed) || errors.Is(r.err, gateway.ErrClosed)) {
			return
		}
		serveErr = errors.Join(serveErr, r.err)
	}
	remaining := 2
	if first != nil {
		// Any exit before shutdown is a failure, even a normally closed listener.
		if ctx.Err() != nil {
			collect(*first)
		} else if first.err == nil {
			serveErr = gateway.ErrClosed
		} else {
			serveErr = first.err
		}
		remaining--
	}
	for range remaining {
		collect(<-results)
	}
	if grace.Err() == context.DeadlineExceeded {
		// Expiry chooses forced shutdown. Actual cleanup was joined above.
		if publicErr == context.DeadlineExceeded {
			publicErr = nil
		}
		if runtimeErr == context.DeadlineExceeded {
			runtimeErr = nil
		}
	}
	return errors.Join(serveErr, publicErr, runtimeErr, cleanupErr)
}
