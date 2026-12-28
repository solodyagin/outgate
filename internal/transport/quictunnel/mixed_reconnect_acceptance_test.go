//go:build outgate_acceptance

package quictunnel

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/registry"
)

func TestMixedTransportWSSReconnect(t *testing.T) {
	checkout := os.Getenv("OUTGATE_TEMPLATE_CHECKOUT")
	if checkout == "" {
		checkout = filepath.Join("..", "..", "..", "..", "outgate-service-template")
	}
	binary := filepath.Join(t.TempDir(), "wss-peer.test")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "test", "-c", "-tags=outgate_acceptance", "-o", binary, "./internal/app")
	cmd.Dir = checkout
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build template WSS test peer: %v\n%s", err, output)
	}
	testMixedTransport(t, &mixedWSSPeer{
		binary: binary, connections: make(chan net.Conn, 8), resume: make(chan struct{}),
	})
}

type mixedWSSPeer struct {
	binary      string
	connections chan net.Conn
	pause       atomic.Bool
	resume      chan struct{}
	ctxKey      struct{}
}

func (p *mixedWSSPeer) observe(server *httptest.Server, next http.HandlerFunc) {
	server.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(ctx, &p.ctxKey, conn)
	}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn := req.Context().Value(&p.ctxKey).(net.Conn)
		select {
		case p.connections <- conn:
		case <-req.Context().Done():
			return
		}
		if p.pause.Load() {
			select {
			case <-p.resume:
			case <-req.Context().Done():
				return
			}
		}
		next(w, req)
	})
}

func (p *mixedWSSPeer) check(t *testing.T, r *SQLiteRuntime, f *runtimeFixture, previous *registry.Session, url string,
	request func(context.Context, string) (*http.Response, *registry.Session),
	readHTTP func(*http.Response, *registry.Session) registry.Transport,
) {
	t.Helper()
	// Discard the manually driven session's TCP connection. The template peer
	// uses the same durable identity after the prior session has been excluded.
	await(t, p.connections)
	input := struct {
		URL                       string
		Register                  v1.Register
		Certificate, Key, CA      []byte
		GatewayCertificate, Grant []byte
	}{
		URL: url, Register: f.reg, Grant: []byte(f.credential),
		GatewayCertificate: f.config.Certificate.Certificate[0],
	}
	cert := f.client.Certificates[0]
	for _, der := range cert.Certificate {
		input.Certificate = append(input.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	input.CA = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[len(cert.Certificate)-1]})
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	must(t, err)
	input.Key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	defer clear(input.Grant)
	defer clear(input.Key)
	defer clear(key)

	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, p.binary, "-test.run=^TestMixedTransportWSSPeer$", "-test.v")
	process.Env = append(os.Environ(), "OUTGATE_MIXED_WSS_PEER=1")
	var output bytes.Buffer
	process.Stdout, process.Stderr = &output, &output
	stdin, err := process.StdinPipe()
	must(t, err)
	must(t, process.Start())
	exited := make(chan error, 1)
	go func() { exited <- process.Wait() }()
	defer func() {
		_ = stdin.Close()
		if t.Failed() {
			cancel()
		}
		if err := <-exited; err != nil {
			t.Errorf("template peer exit: %v\n%s", err, &output)
		}
	}()
	must(t, json.NewEncoder(stdin).Encode(input))

	ready := func() bool {
		_, err := r.Routes().OutgoingRole(f.reg.ServiceID, f.reg.InstanceID, f.reg.Version)
		return err == nil
	}
	selected := func() *registry.Session {
		t.Helper()
		for i := 0; i < 2; i++ {
			response, session := request(ctx, "")
			if readHTTP(response, session) == registry.WSS {
				return session
			}
		}
		t.Fatal("the WSS replica was not selected alongside QUIC")
		return nil
	}

	connection := await(t, p.connections)
	eventually(t, ready)
	first := selected()
	if first == previous {
		t.Fatal("template peer reused the manually closed session")
	}

	// Close the underlying TCP socket without a WSS close frame. Hold the
	// next Upgrade until the test has observed the QUIC-only interval.
	p.pause.Store(true)
	defer func() {
		if p.pause.Swap(false) {
			close(p.resume)
		}
	}()
	must(t, connection.Close())
	eventually(t, func() bool {
		_, err := r.Resolve(first)
		return errors.Is(err, ErrRuntimeClosed) && !ready()
	})
	for i := 0; i < 3; i++ {
		if readHTTP(request(ctx, "")) != registry.QUIC {
			t.Fatal("the disconnected WSS replica remained selectable")
		}
	}

	await(t, p.connections)
	p.pause.Store(false)
	close(p.resume)
	eventually(t, ready)
	second := selected()
	if second == first || second.Instance() != first.Instance() {
		t.Fatal("WSS reconnect did not publish a new session for the same replica")
	}
	if _, err := r.Resolve(first); !errors.Is(err, ErrRuntimeClosed) {
		t.Fatal("the old session resolved after reconnect", err)
	}
	firstTransport := readHTTP(request(ctx, ""))
	if firstTransport == readHTTP(request(ctx, "")) {
		t.Fatal("round-robin did not resume after WSS reconnect")
	}
	t.Log("template WSS replica rejoined QUIC/WSS round-robin after an abrupt TCP close")
}
