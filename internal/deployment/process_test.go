package deployment

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/solodyagin/outgate/internal/transport/quictunnel"
)

type processRuntime struct {
	started    chan struct{}
	stop       chan struct{}
	once       sync.Once
	failure    error
	beforeStop func() error
}

func (r *processRuntime) Serve(net.Listener, net.PacketConn) error {
	close(r.started)
	<-r.stop
	if r.failure != nil {
		return r.failure
	}
	return quictunnel.ErrRuntimeClosed
}
func (r *processRuntime) GracefulShutdown(context.Context) error {
	if r.beforeStop != nil {
		if err := r.beforeStop(); err != nil {
			return err
		}
	}
	r.once.Do(func() { close(r.stop) })
	return nil
}
func (r *processRuntime) Shutdown(ctx context.Context) error { return r.GracefulShutdown(ctx) }

func TestIngressProcessCancellationAndListenerFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "failure"}[fail], func(t *testing.T) {
			seed := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			cert := seed.TLS.Clone()
			seed.Close()
			frontend, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer frontend.Close()
			service, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			packet, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			entered, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			server := &http.Server{TLSConfig: cert, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				<-release
				w.WriteHeader(503)
				close(completed)
			})}
			runtime := &processRuntime{started: make(chan struct{}), stop: make(chan struct{})}
			externalJoined := make(chan struct{})
			runtime.beforeStop = func() error {
				select {
				case <-externalJoined:
				default:
					return errors.New("shared runtime stopped before external worker returned")
				}
				select {
				case <-completed:
					return nil
				default:
					return errors.New("shared runtime stopped before public handler returned")
				}
			}
			sentinel := errors.New("listener failed")
			if fail {
				runtime.failure = sentinel
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				result <- serveIngress(ctx, runtime, server, service, packet, frontend, func() { close(externalJoined) })
			}()
			<-runtime.started
			response := make(chan error, 1)
			go func() {
				client := seed.Client()
				client.Timeout = 5 * time.Second
				res, err := client.Get("https://" + frontend.Addr().String())
				if err == nil {
					res.Body.Close()
				}
				response <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("public server did not start")
			}
			if fail {
				runtime.once.Do(func() { close(runtime.stop) })
			} else {
				cancel()
			}
			select {
			case err := <-result:
				t.Fatalf("returned before handler cleanup: %v", err)
			default:
			}
			close(release)
			select {
			case err := <-result:
				if fail && !errors.Is(err, sentinel) || !fail && err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("process did not stop")
			}
			select {
			case <-completed:
			default:
				t.Fatal("handler not joined")
			}
			if err := <-response; err != nil {
				t.Fatal(err)
			}
		})
	}
}
