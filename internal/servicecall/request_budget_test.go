package servicecall

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/resourcebudget"
)

func requestPool(t *testing.T, total, perTarget int) *resourcebudget.RequestBudget {
	t.Helper()
	pool, err := resourcebudget.NewRequests(resourcebudget.RequestLimits{Total: total, PerTarget: perTarget})
	must(t, err)
	return pool
}
func waitRequestStats(t *testing.T, pool *resourcebudget.RequestBudget, want resourcebudget.RequestStats) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for pool.Stats() != want {
		if time.Now().After(deadline) {
			t.Fatal("request ownership", pool.Stats(), "want", want)
		}
		time.Sleep(time.Millisecond)
	}
}

// A real signed SSE keeps its slot after headers, and while Body.Close blocks
// even after the external client disconnects. A second listener shares the pool.
func TestSignedRequestBudgetHoldsThroughCleanup(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP1", true: "HTTP2"}[h2], func(t *testing.T) {
			f := testFixture(t)
			pool := requestPool(t, 2, 1)
			f.config.Requests = pool
			closeEntered, closeRelease := make(chan struct{}), make(chan struct{})
			var unblock sync.Once
			defer unblock.Do(func() { close(closeRelease) })
			var resolutions atomic.Int32
			f.config.Resolve = func(_ context.Context, _ registry.Decision) (Recipient, error) {
				resolutions.Add(1)
				return Recipient{Key: f.recipient, Transport: transport{handle: f.selected, send: func(r *http.Request) (*http.Response, error) {
					_, err := io.Copy(io.Discard, r.Body)
					_ = r.Body.Close()
					if err != nil {
						return nil, err
					}
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: &cleanupBody{ctx: r.Context(), entered: closeEntered, release: closeRelease}, ContentLength: -1}, nil
				}}}, nil
			}
			var servers []*httptest.Server
			newServer := func() (*http.Client, string) {
				configured, err := NewServer(f.config)
				must(t, err)
				server := httptest.NewUnstartedServer(configured.Handler)
				server.TLS = configured.TLSConfig
				server.EnableHTTP2 = h2
				server.StartTLS()
				servers = append(servers, server)
				tr := &http.Transport{TLSClientConfig: f.clientTLS, ForceAttemptHTTP2: h2}
				t.Cleanup(tr.CloseIdleConnections)
				return &http.Client{Transport: tr, Timeout: 3 * time.Second}, server.URL
			}
			// Ensure a failed assertion cannot deadlock httptest.Close on blocked cleanup.
			defer func() {
				unblock.Do(func() { close(closeRelease) })
				for _, s := range servers {
					s.Close()
				}
			}()
			first, address := newServer()
			second, otherAddress := newServer()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			response, err := first.Do(signedRequest(t, address, publicURI, callerID, 0, f.call).WithContext(ctx))
			must(t, err)
			if response.StatusCode != 200 || h2 && response.ProtoMajor != 2 {
				t.Fatal("stream not established", response.StatusCode, response.Proto)
			}
			if pool.Stats() != (resourcebudget.RequestStats{Requests: 1, Targets: 1}) {
				t.Fatal("headers released slot", pool.Stats())
			}
			rejectOne := func() {
				t.Helper()
				rejected, err := second.Do(signedRequest(t, otherAddress, publicURI, callerID, 0, f.call))
				must(t, err)
				_ = rejected.Body.Close()
				if rejected.StatusCode != 429 || rejected.Header.Get("Retry-After") != "1" || resolutions.Load() != 1 || f.replay.count() != 1 {
					t.Fatal("quota after replay/resolve or separate pool", rejected.StatusCode, resolutions.Load(), f.replay.count())
				}
			}
			rejectOne()
			cancel()
			_ = response.Body.Close()
			select {
			case <-closeEntered:
			case <-time.After(2 * time.Second):
				t.Fatal("cleanup not reached")
			}
			rejectOne()
			unblock.Do(func() { close(closeRelease) })
			waitRequestStats(t, pool, resourcebudget.RequestStats{})
			// A fresh request can use the slot once actual cleanup has finished.
			f.config.Resolve = func(_ context.Context, _ registry.Decision) (Recipient, error) {
				return Recipient{Key: f.recipient, Transport: transport{handle: f.selected, send: func(r *http.Request) (*http.Response, error) {
					_, err := io.Copy(io.Discard, r.Body)
					_ = r.Body.Close()
					if err != nil {
						return nil, err
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2}, nil
				}}}, nil
			}
			third, thirdAddress := newServer()
			recovered, err := third.Do(signedRequest(t, thirdAddress, publicURI, callerID, 0, f.call))
			must(t, err)
			_, err = io.Copy(io.Discard, recovered.Body)
			must(t, err)
			_ = recovered.Body.Close()
			if recovered.StatusCode != 200 {
				t.Fatal("slot not reusable", recovered.StatusCode)
			}
			waitRequestStats(t, pool, resourcebudget.RequestStats{})
		})
	}
}

type cleanupBody struct {
	ctx              context.Context
	entered, release chan struct{}
}

func (b *cleanupBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (b *cleanupBody) Close() error             { close(b.entered); <-b.release; return nil }

func TestRequestBudgetPreDispatchFailuresRelease(t *testing.T) {
	for _, stage := range []string{"resolve", "replay", "transport"} {
		t.Run(stage, func(t *testing.T) {
			f := testFixture(t)
			pool := requestPool(t, 1, 1)
			f.config.Requests = pool
			switch stage {
			case "resolve":
				f.config.Resolve = func(context.Context, registry.Decision) (Recipient, error) {
					return Recipient{}, errors.New("unavailable")
				}
			case "replay":
				f.replay.afterCommit = func() { f.config.Routes.Disconnect(f.selected) }
			case "transport":
				customTransport(f, func(r *http.Request) (*http.Response, error) {
					_ = r.Body.Close()
					return nil, errors.New("unavailable")
				})
			}
			server, err := NewServer(f.config)
			must(t, err)
			address, client := runServer(t, server, f.clientTLS)
			response, err := client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
			must(t, err)
			_ = response.Body.Close()
			if response.StatusCode == 200 {
				t.Fatal("failure dispatched")
			}
			waitRequestStats(t, pool, resourcebudget.RequestStats{})
		})
	}
	f := testFixture(t)
	f.config.Requests = &resourcebudget.RequestBudget{}
	if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
		t.Fatal("zero budget", err)
	}
}

// Returning final response headers does not end a RoundTripper's ownership of
// its request Body: the standard contract allows a later asynchronous Close.
func TestRequestBudgetAsyncUploadClose(t *testing.T) {
	f := testFixture(t)
	pool := requestPool(t, 1, 1)
	f.config.Requests = pool
	upload := make(chan io.ReadCloser, 1)
	customTransport(f, func(r *http.Request) (*http.Response, error) {
		upload <- r.Body
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2}, nil
	})
	configured, err := NewServer(f.config)
	must(t, err)
	address, client := runServer(t, configured, f.clientTLS)
	response, err := client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
	must(t, err)
	_, err = io.Copy(io.Discard, response.Body)
	must(t, err)
	_ = response.Body.Close()
	body := <-upload
	defer body.Close()
	if pool.Stats() != (resourcebudget.RequestStats{Requests: 1, Targets: 1}) {
		t.Fatal("early upload release", pool.Stats())
	}
	rejected, err := client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
	must(t, err)
	_ = rejected.Body.Close()
	if rejected.StatusCode != 429 || f.replay.count() != 1 {
		t.Fatal("pending upload bypass", rejected.StatusCode, f.replay.count())
	}
	must(t, body.Close())
	waitRequestStats(t, pool, resourcebudget.RequestStats{})
}

func TestRequestBudgetReadOutlivesClose(t *testing.T) {
	pool := requestPool(t, 1, 1)
	lease, err := pool.Acquire(targetID)
	must(t, err)
	owner := &requestOwner{refs: 1, lease: lease}
	source := &readAfterClose{entered: make(chan struct{}), release: make(chan struct{})}
	body := owner.track(source)
	finished := make(chan struct{})
	go func() { defer close(finished); _, _ = body.Read(make([]byte, 1)) }()
	<-source.entered
	must(t, body.Close())
	owner.release()
	if pool.Stats().Requests != 1 {
		t.Error("Close released an active Read")
	}
	close(source.release)
	<-finished
	waitRequestStats(t, pool, resourcebudget.RequestStats{})
	if _, err := body.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("read after close", err)
	}
	must(t, body.Close())
}

type readAfterClose struct{ entered, release chan struct{} }

func (b *readAfterClose) Read([]byte) (int, error) { close(b.entered); <-b.release; return 0, io.EOF }
func (*readAfterClose) Close() error               { return nil }

func TestRequestBudgetTotalRejectsBeforeReplay(t *testing.T) {
	f := testFixture(t)
	pool := requestPool(t, 1, 2)
	f.config.Requests = pool
	lease, err := pool.Acquire("another-target")
	must(t, err)
	defer lease.Release()
	server, err := NewServer(f.config)
	must(t, err)
	address, client := runServer(t, server, f.clientTLS)
	response, err := client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
	must(t, err)
	_ = response.Body.Close()
	if response.StatusCode != 429 || f.replay.count() != 0 || f.calls.Load() != 0 {
		t.Fatal("total bound", response.StatusCode, f.replay.count(), f.calls.Load())
	}
	if pool.Stats() != (resourcebudget.RequestStats{Requests: 1, Targets: 1}) {
		t.Fatal("rejected target created state", pool.Stats())
	}
}

func TestRequestBudgetRejectsSlowUnreadUpload(t *testing.T) {
	f := testFixture(t)
	pool := requestPool(t, 1, 1)
	f.config.Requests = pool
	lease, err := pool.Acquire(targetID)
	must(t, err)
	defer lease.Release()
	server, err := NewServer(f.config)
	must(t, err)
	address, _ := runServer(t, server, f.clientTLS)
	parsed, err := url.Parse(address)
	must(t, err)
	conn, err := tls.Dial("tcp", parsed.Host, f.clientTLS)
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(time.Second)))
	req := signedRequest(t, address, publicURI, callerID, 0, f.call)
	_, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 8\r\n", req.URL.RequestURI(), req.Host)
	must(t, err)
	must(t, req.Header.Write(conn))
	_, err = io.WriteString(conn, "\r\n")
	must(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), req)
	must(t, err)
	defer response.Body.Close()
	if response.StatusCode != 429 || !response.Close || f.replay.count() != 0 {
		t.Fatal("slow upload delayed rejection or spent nonce", response.StatusCode, response.Close, f.replay.count())
	}
}

func TestRequestBudgetExpiredResolveRetainsSlot(t *testing.T) {
	f := testFixture(t)
	pool := requestPool(t, 2, 1)
	f.config.Requests = pool
	f.config.HTTP.RequestTimeout = 100 * time.Millisecond
	entered, cleaning, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	f.config.Resolve = func(ctx context.Context, _ registry.Decision) (Recipient, error) {
		close(entered)
		<-ctx.Done()
		close(cleaning)
		<-release
		return Recipient{}, ctx.Err()
	}
	server, err := NewServer(f.config)
	must(t, err)
	address, client := runServer(t, server, f.clientTLS)
	defer unblock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	req := signedRequest(t, address, publicURI, callerID, 0, f.call).WithContext(ctx)
	go func() {
		defer close(done)
		response, err := client.Do(req)
		if err == nil {
			_ = response.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("resolve not called")
	}
	cancel()
	select {
	case <-cleaning:
	case <-time.After(time.Second):
		t.Fatal("resolve not canceled")
	}
	if pool.Stats().Requests != 1 {
		t.Fatal("cancellation released live callback")
	}
	response, err := client.Do(signedRequest(t, address, publicURI, callerID, 0, f.call))
	must(t, err)
	_ = response.Body.Close()
	if response.StatusCode != 429 || f.replay.count() != 0 {
		t.Fatal("canceled resolve bypass", response.StatusCode, f.replay.count())
	}
	unblock()
	<-done
	waitRequestStats(t, pool, resourcebudget.RequestStats{})
}
