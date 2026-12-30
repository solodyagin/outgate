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

	"github.com/solodyagin/outgate/internal/registry"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func retryTestServer(t *testing.T, origin http.Handler) (*http.Server, string, *x509.CertPool) {
	t.Helper()
	upstream := httptest.NewUnstartedServer(origin)
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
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
		Routes: routes, Ready: func(context.Context) error { return nil },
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
			}))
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
	for _, fault := range []string{"reset", "goaway"} {
		t.Run(fault, func(t *testing.T) {
			var attempts atomic.Int32
			entered := make(chan struct{})
			canceled := make(chan struct{})
			release := make(chan struct{})
			server, addr, roots := retryTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/fresh" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if attempts.Add(1) != 1 {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				close(entered)
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-release:
					w.WriteHeader(http.StatusNoContent)
				}
			}))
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
				for _, field := range []hpack.HeaderField{
					{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
					{Name: ":authority", Value: addr}, {Name: ":path", Value: path},
				} {
					require(t, encoder.WriteField(field))
				}
				require(t, framer.WriteHeaders(http2.HeadersFrameParam{
					StreamID: stream, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true,
				}))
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
			wait(entered, "origin handler")
			switch fault {
			case "reset":
				require(t, framer.WriteRSTStream(1, http2.ErrCodeCancel))
				wait(canceled, "origin cancellation")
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
			if count := attempts.Load(); count != 1 {
				t.Fatalf("origin attempts = %d, want 1", count)
			}
		})
	}
}
