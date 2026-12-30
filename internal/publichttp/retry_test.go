package publichttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/transport/wss"
	"github.com/solodyagin/outgate/internal/registry"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func retryTestServer(t *testing.T, origin http.Handler, ready func(context.Context) error, handshake func(*tls.ClientHelloInfo) (*tls.Config, error)) (*http.Server, string, *x509.CertPool) {
	t.Helper()
	upstream := httptest.NewUnstartedServer(origin)
	upstream.EnableHTTP2 = true
	upstream.TLS = &tls.Config{GetConfigForClient: handshake}
	if ready == nil {
		ready = func(context.Context) error { return nil }
	}
	upstream.StartTLS()
	t.Cleanup(func() {
		upstream.CloseClientConnections()
		upstream.Close()
	})
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstream.Certificate())
	cert, roots := nativeCertificate(t)
	routes, err := registry.New(registry.Config{
		Services: map[string]registry.ServiceConfig{
			"frontend": {AllowedPaths: []string{"/"}, Rollout: registry.Rollout{Stable: "v1"}},
		},
		FrontendService: "frontend", FrontendEnabled: true,
	})
	require(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	addr := listener.Addr().String()
	server, err := NewServer(Config{
		Certificate: cert, CertificateUntil: cert.Leaf.NotAfter,
		Authorities: []string{addr}, Upstream: upstream.URL, UpstreamRoots: upstreamRoots, UpstreamRootsUntil: time.Now().Add(time.Hour),
		Routes: routes, Ready: ready,
		FrontendCSP: "script-src 'self'; connect-src 'self'; frame-ancestors 'none'", ReadHeaderTimeout: time.Second,
		MaxHeaderBytes: 32768, MaxHeaderFields: 100, MaxRequestLineBytes: 8192,
	})
	require(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.ServeTLS(listener, "", ""); err != http.ErrServerClosed {
			t.Errorf("public HTTPS listener: %v", err)
		}
	}()
	t.Cleanup(func() {
		_ = server.Close()
		<-done
	})
	return server, addr, roots
}

func TestFrontendOriginHandshakeDisconnectBeforeRequest(t *testing.T) {
	var handshakes, operations, probes atomic.Int32
	_, addr, roots := retryTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/operation" {
			operations.Add(1)
		} else {
			probes.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}), nil, func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if handshakes.Add(1) == 2 {
			_ = hello.Conn.Close()
			return nil, io.ErrUnexpectedEOF
		}
		return nil, nil
	})
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for _, path := range []string{"/probe", "/operation", "/probe"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+path, nil)
		require(t, err)
		want := http.StatusNoContent
		var reused bool
		if path == "/operation" {
			want = http.StatusBadGateway
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
			}))
		}
		response, err := client.Do(req)
		require(t, err)
		_, err = io.Copy(io.Discard, response.Body)
		require(t, err)
		require(t, response.Body.Close())
		if response.ProtoMajor != 1 || response.StatusCode != want || (path == "/operation" && !reused) {
			t.Fatalf("%s: protocol=%s status=%d want=%d reused=%t", path, response.Proto, response.StatusCode, want, reused)
		}
	}
	if handshakes.Load() != 3 || operations.Load() != 0 || probes.Load() != 2 {
		t.Fatalf("handshakes=%d operations=%d probes=%d", handshakes.Load(), operations.Load(), probes.Load())
	}
}

func TestFrontendNoReplayAfterOriginCloseOnReusedHTTP1(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			var attempts atomic.Int32
			originPeers := make(chan string, 1)
			_, addr, roots := retryTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/warmup" {
					originPeers <- r.RemoteAddr
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if attempts.Add(1) != 1 {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if r.ProtoMajor != 1 || r.RemoteAddr == <-originPeers {
					t.Error("the proxy reused an origin connection or negotiated HTTP/2")
				}
				if r.Method != method {
					t.Errorf("origin method = %s, want %s", r.Method, method)
				}
				if method == http.MethodPost {
					body, err := io.ReadAll(r.Body)
					if err != nil || string(body) != "operation" || r.Header.Get("Idempotency-Key") != "retry-test" {
						t.Errorf("origin did not receive the POST body and idempotency key: %v", err)
					}
				}
				// The origin received the operation but lost its response.
				panic(http.ErrAbortHandler)
			}), nil, nil)
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			transport := &http.Transport{Protocols: protocols, TLSClientConfig: &tls.Config{RootCAs: roots}}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			warmup, err := client.Get("https://" + addr + "/warmup")
			require(t, err)
			require(t, warmup.Body.Close())
			if warmup.StatusCode != http.StatusNoContent {
				t.Fatalf("warmup HTTP status: %d", warmup.StatusCode)
			}

			var body io.Reader
			if method == http.MethodPost {
				body = strings.NewReader("operation")
			}
			req, err := http.NewRequestWithContext(t.Context(), method, "https://"+addr+"/operation", body)
			require(t, err)
			if method == http.MethodPost {
				req.Header.Set("Idempotency-Key", "retry-test")
				if req.GetBody == nil {
					t.Fatal("POST fixture must be replayable by the HTTP client")
				}
			}
			var reused bool
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
			}))
			resp, err := client.Do(req)
			require(t, err)
			defer resp.Body.Close()
			if !reused || resp.StatusCode != http.StatusBadGateway || attempts.Load() != 1 {
				t.Fatalf("reused ingress = %v, HTTP status = %d, origin attempts = %d", reused, resp.StatusCode, attempts.Load())
			}
		})
	}
}

func TestFrontendHTTP2ResetAndGoAwayDoNotReplay(t *testing.T) {
	for _, fault := range []string{"reset before dispatch", "reset", "reset during upload", "goaway"} {
		t.Run(fault, func(t *testing.T) {
			var attempts atomic.Int32
			entered := make(chan struct{})
			canceled := make(chan struct{})
			release := make(chan struct{})
			var readyCalls atomic.Int32
			ready := func(ctx context.Context) error {
				if fault != "reset before dispatch" || readyCalls.Add(1) != 1 {
					return nil
				}
				close(entered)
				<-ctx.Done()
				close(canceled)
				return ctx.Err()
			}
			server, addr, roots := retryTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/fresh" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if attempts.Add(1) != 1 {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if fault == "reset before dispatch" {
					t.Error("canceled request reached the origin")
					return
				}
				if fault == "reset during upload" {
					prefix := make([]byte, len("prefix"))
					if _, err := io.ReadFull(r.Body, prefix); err != nil || string(prefix) != "prefix" {
						t.Errorf("upload prefix = %q, error = %v", prefix, err)
					}
				}
				close(entered)
				if fault == "reset during upload" {
					if _, err := io.Copy(io.Discard, r.Body); err == nil {
						t.Error("reset left the origin with a complete upload")
					}
					close(canceled)
					return
				}
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-release:
					w.WriteHeader(http.StatusNoContent)
				}
			}), ready, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := (&tls.Dialer{Config: &tls.Config{RootCAs: roots, NextProtos: []string{"h2"}}}).DialContext(ctx, "tcp", addr)
			require(t, err)
			defer conn.Close()
			if conn.(*tls.Conn).ConnectionState().NegotiatedProtocol != "h2" {
				t.Fatal("expected HTTP/2")
			}
			deadline, _ := ctx.Deadline()
			require(t, conn.SetDeadline(deadline))
			_, err = io.WriteString(conn, http2.ClientPreface)
			require(t, err)
			framer := http2.NewFramer(conn, conn)
			framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
			require(t, framer.WriteSettings())
			writeRequest := func(stream uint32, path string) {
				t.Helper()
				var block bytes.Buffer
				encoder := hpack.NewEncoder(&block)
				upload := fault == "reset during upload" && path == "/operation"
				method := http.MethodGet
				if upload {
					method = http.MethodPost
				}
				for _, field := range []hpack.HeaderField{
					{Name: ":method", Value: method}, {Name: ":scheme", Value: "https"},
					{Name: ":authority", Value: addr}, {Name: ":path", Value: path},
				} {
					require(t, encoder.WriteField(field))
				}
				require(t, framer.WriteHeaders(http2.HeadersFrameParam{
					StreamID: stream, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: !upload,
				}))
				if upload {
					require(t, framer.WriteData(stream, false, []byte("prefix")))
				}
			}
			readUntil := func(match func(http2.Frame) bool) {
				t.Helper()
				for {
					frame, err := framer.ReadFrame()
					require(t, err)
					if settings, ok := frame.(*http2.SettingsFrame); ok && !settings.IsAck() {
						require(t, framer.WriteSettingsAck())
					}
					if match(frame) {
						return
					}
				}
			}
			wait := func(event <-chan struct{}, description string) {
				t.Helper()
				select {
				case <-event:
				case <-ctx.Done():
					t.Fatalf("waiting for %s: %v", description, ctx.Err())
				}
			}
			expectResponse := func(stream uint32) {
				var gotHeaders bool
				readUntil(func(frame http2.Frame) bool {
					if frame.Header().StreamID != stream {
						return false
					}
					switch frame := frame.(type) {
					case *http2.MetaHeadersFrame:
						if status := frame.PseudoValue("status"); status != "204" {
							t.Fatalf("stream %d returned HTTP %s, want 204", stream, status)
						}
						gotHeaders = true
						return frame.StreamEnded()
					case *http2.DataFrame:
						if !gotHeaders || len(frame.Data()) != 0 {
							t.Fatalf("unexpected DATA on stream %d", stream)
						}
						return frame.StreamEnded()
					case *http2.RSTStreamFrame:
						t.Fatalf("stream %d reset: %v", stream, frame.ErrCode)
					}
					return false
				})
			}

			writeRequest(1, "/operation")
			wait(entered, "readiness gate or origin handler")
			switch fault {
			case "reset before dispatch", "reset", "reset during upload":
				require(t, framer.WriteRSTStream(1, http2.ErrCodeCancel))
				wait(canceled, "request cancellation")
				writeRequest(3, "/fresh")
				expectResponse(3)
			case "goaway":
				drained := make(chan error, 1)
				go func() { drained <- server.Shutdown(ctx) }()
				readUntil(func(frame http2.Frame) bool {
					goaway, ok := frame.(*http2.GoAwayFrame)
					if ok && (goaway.ErrCode != http2.ErrCodeNo || goaway.LastStreamID < 1) {
						t.Fatalf("GOAWAY did not preserve the active stream: %v", goaway)
					}
					return ok
				})
				close(release)
				expectResponse(1)
				require(t, <-drained)
			}
			wantAttempts := int32(1)
			if fault == "reset before dispatch" {
				wantAttempts = 0
			}
			if count := attempts.Load(); count != wantAttempts {
				t.Fatalf("origin attempts = %d, want %d", count, wantAttempts)
			}
		})
	}
}

type drainTestTransport struct {
	roundTripFunc
	beforeDrain roundTripFunc
}

func (t drainTestTransport) RoundTripUnlessDraining(r *http.Request) (*http.Response, error) {
	return t.beforeDrain.RoundTrip(r)
}

func TestPublicPostReassignsOnlyAfterConfirmedPreSendWSSDrain(t *testing.T) {
	for _, scenario := range []struct {
		name string
		want int
	}{
		{"during admission", http.StatusNoContent},
		{"at stream start", http.StatusNoContent},
		{"after dispatch", http.StatusBadGateway},
		{"revision changed", http.StatusServiceUnavailable},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			cert, roots := nativeCertificate(t)
			routes, err := registry.New(registry.Config{
				Services: map[string]registry.ServiceConfig{
					"demo": {AllowedPaths: []string{"/upload"}, Rollout: registry.Rollout{Stable: "v1"}},
				},
			})
			require(t, err)
			register := func(id string, transport registry.Transport) *registry.Session {
				t.Helper()
				reg := v1.Register{Type: "register", ProtocolVersion: 1, Capabilities: v1.BaselineCapabilities(),
					RequiredCapabilities: v1.BaselineCapabilities(), ServiceID: "demo", InstanceID: id, Version: "v1",
					Paths: []string{"/upload"}, PathMode: "preserve", MaxConcurrentRequests: 4}
				result, err := routes.RegisterAuthorized(reg, transport)
				require(t, err)
				_, err = routes.BindTransport(result.Session, reg, transport)
				require(t, err)
				require(t, routes.SetReady(result.Session, true))
				return result.Session
			}
			retiring := register("demo-1", registry.WSS)
			replacement := register("demo-2", registry.QUIC)
			require(t, routes.ActivateAuthorized("demo", "/upload", routes.Revision()))
			var first, second, delivered atomic.Int32
			old := drainTestTransport{beforeDrain: func(req *http.Request) (*http.Response, error) {
				first.Add(1)
				require(t, routes.Drain(retiring))
				if scenario.name == "after dispatch" {
					_, _ = io.Copy(io.Discard, req.Body)
					_ = req.Body.Close()
					return nil, io.ErrUnexpectedEOF
				}
				if scenario.name == "revision changed" {
					require(t, routes.RetireAuthorized("demo", "/upload", routes.Revision()))
				}
				return nil, wss.ErrDrainingBeforeSend
			}}
			handler, err := NewServer(Config{
				Certificate: cert, CertificateUntil: cert.Leaf.NotAfter, Authorities: []string{"gateway.test"},
				Upstream: "https://127.0.0.1:1", UpstreamRoots: roots, UpstreamRootsUntil: cert.Leaf.NotAfter,
				FrontendCSP: "script-src 'self'; connect-src 'self'; frame-ancestors 'none'", ReadHeaderTimeout: time.Second,
				MaxHeaderBytes: 32768, MaxHeaderFields: 100, MaxRequestLineBytes: 8192,
				Routes: routes, Ready: func(context.Context) error { return nil },
				Browser: &BrowserConfig{AllowedOrigins: []string{"https://gateway.test"}},
				Resolve: func(ctx context.Context, route registry.Decision, method, uri string) (http.RoundTripper, error) {
					if method != http.MethodPost || uri != "/upload" || route.ServiceID != "demo" || route.Version != "v1" {
						t.Errorf("unexpected authorization inputs: %v %s %s", route, method, uri)
					}
					if route.Session == retiring {
						if scenario.name == "during admission" {
							require(t, routes.Drain(retiring))
						}
						return old, nil
					}
					if route.Session != replacement {
						t.Error("unexpected replacement")
					}
					second.Add(1)
					return roundTripFunc(func(req *http.Request) (*http.Response, error) {
						delivered.Add(1)
						body, err := io.ReadAll(req.Body)
						require(t, err)
						require(t, req.Body.Close())
						if string(body) != "operation" || req.Header.Get("X-Tunnel-Instance") != "demo-2" {
							t.Errorf("reassigned request: body=%q instance=%q", body, req.Header.Get("X-Tunnel-Instance"))
						}
						return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody}, nil
					}), nil
				},
			})
			require(t, err)
			req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("operation"))
			req.Host = "gateway.test"
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Origin", "https://gateway.test")
			res := httptest.NewRecorder()
			handler.Handler.ServeHTTP(res, req)
			wantFirst := int32(1)
			if scenario.name == "during admission" {
				wantFirst = 0
			}
			wantReplacement := int32(0)
			if scenario.want == http.StatusNoContent {
				wantReplacement = 1
			}
			if res.Code != scenario.want || first.Load() != wantFirst || second.Load() != wantReplacement || delivered.Load() != wantReplacement {
				t.Fatalf("status=%d first=%d replacement authorization=%d delivery=%d", res.Code, first.Load(), second.Load(), delivered.Load())
			}
		})
	}
}
