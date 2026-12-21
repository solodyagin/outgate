package deployment

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/solodyagin/outgate-sdk/replay"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/tlsfiles"
)

// State, security, transport and shared resources come from the same YAML.
// Explicit installation evidence/reservations are supplied by this harness.
func TestSharedIngressPlanOpensProvisionedRuntime(t *testing.T) {
	_, v := fixture(t)
	caller := obj(obj(obj(v, "interservice"), "callers"), "my-service")
	recipient := obj(obj(obj(v, "interservice"), "recipients"), "reports-service")
	v["services"] = map[string]any{"api": map[string]any{"allowed_paths": []any{"/api"}, "rollout": map[string]any{"stable_version": "1.0.0"}, "grant_permissions": map[string]any{"allowed_path_modes": []any{"preserve"}}}}
	v["frontend_override"] = map[string]any{"enabled": false}
	access := obj(v, "interservice")
	access["callers"] = map[string]any{"api": caller}
	access["recipients"] = map[string]any{"api": recipient}
	access["policies"] = []any{map[string]any{"caller": "api", "target": "api", "paths": []any{"/api"}, "methods": []any{"GET"}, "allow_background": true, "allow_user_context": false}}
	obj(obj(v, "storage"), "control")["path"] = filepath.Join(t.TempDir(), "control.db")
	obj(obj(v, "storage"), "replay")["path"] = filepath.Join(t.TempDir(), "replay.db")
	publicTLS := obj(obj(v, "server"), "tls")
	serviceTLS := obj(obj(v, "tunnel"), "tls")
	publicTLS["cert_file"], publicTLS["key_file"] = serviceTLS["cert_file"], serviceTLS["key_file"]
	obj(v, "upstream")["ca_file"] = caFile(t, newCA(t, nil))
	doc := document(t, v)
	statePlan, err := PlanSQLiteState(doc, installation())
	if err != nil {
		t.Fatal(err)
	}
	components, err := statePlan.Configs()
	if err != nil {
		t.Fatal(err)
	}
	control := components.Control
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	feed := gateway.OutgoingPublication{Caller: "api", Instance: "instance-1", GatewayOwner: "gateway",
		Origin: "https://gateway.example.com:9443", SigningKeyID: "my-call-1", Epoch: [32]byte{7},
		Checkpoint: filepath.Join(t.TempDir(), "checkpoint.json"), Directory: t.TempDir()}
	input := SharedIngressInputs{State: installation(), Transport: transportReservations(), TCPConnectionBytes: 65536,
		TunnelNames: []string{"tunnel.example.com"}, SigningKeysNotAfter: time.Now().Add(time.Hour),
		OutgoingPublications: []gateway.OutgoingPublication{feed}}
	plan, err := PlanSharedIngress(doc, input)
	check(err)
	if quic, service, err := plan.Addresses(); err != nil || quic == "" || service == "" {
		t.Fatal("startup plan did not retain listener addresses", err)
	}
	if _, _, err = plan.Open(t.Context(), gateway.Config{}); !errors.Is(err, gateway.ErrOutgoingPublication) {
		t.Fatal("startup accepted an unprovisioned checkpoint", err)
	}
	if _, err = os.Stat(feed.Checkpoint); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("startup created a checkpoint", err)
	}
	check(os.Chmod(filepath.Dir(feed.Checkpoint), 0750))
	check(os.Chmod(feed.Directory, 0750))
	check(gateway.InitializeOutgoingCheckpoint(feed))
	for _, edit := range []func(*gateway.OutgoingPublication){
		func(c *gateway.OutgoingPublication) { c.Epoch = input.State.ControlEpoch },
		func(c *gateway.OutgoingPublication) { c.Epoch = input.State.ReplayEpoch },
		func(c *gateway.OutgoingPublication) { c.SigningKeyID = "unprovisioned-key" },
	} {
		invalid := feed
		edit(&invalid)
		if invalid.Epoch != feed.Epoch {
			invalid.Checkpoint = filepath.Join(t.TempDir(), "checkpoint.json")
			check(os.Chmod(filepath.Dir(invalid.Checkpoint), 0750))
			check(gateway.InitializeOutgoingCheckpoint(invalid))
		}
		invalidInput := input
		invalidInput.OutgoingPublications = []gateway.OutgoingPublication{invalid}
		invalidPlan, err := PlanSharedIngress(doc, invalidInput)
		check(err)
		if _, _, err = invalidPlan.Open(t.Context(), gateway.Config{}); !errors.Is(err, gateway.ErrOutgoingPublication) {
			t.Fatal("startup accepted invalid feed evidence", err)
		}
	}
	check(controlstate.Initialize(t.Context(), control))
	store, err := controlstate.Open(t.Context(), control)
	check(err)
	routes := components.Registry
	reg, err := registry.New(routes)
	check(err)
	snapshot, err := reg.MarshalSnapshot()
	check(err)
	id, err := uuid.NewV7()
	check(err)
	_, err = store.CommitRegistry(t.Context(), controlstate.Change{OperationID: id.String(), Actor: "operator", ExpectedRevision: 1, Reason: "deployment sources integration"}, routes, snapshot, nil)
	check(err)
	check(store.Close())
	replayConfig := components.Replay
	check(replay.InitializeSQLite(t.Context(), replayConfig))
	// Changing the caller's input cannot replace the feed held by the plan.
	input.OutgoingPublications[0].SigningKeyID = "unprovisioned-key"
	runtime, sources, err := plan.Open(t.Context(), gateway.Config{})
	check(err)
	public, err := OpenPublicFrontend(t.Context(), doc, runtime)
	check(err)
	if public.Addr != ":8443" || public.TLSConfig == nil || public.Handler == nil {
		t.Fatal("public HTTPS listener was not prepared from the launch document")
	}
	// Handler calls use real readiness and may not reach the SPA while the
	// shared runtime is still in its replay recovery barrier.
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "gateway.example.com:8443"
	req.TLS = &tls.ConnectionState{}
	recorder := httptest.NewRecorder()
	public.Handler.ServeHTTP(recorder, req)
	if recorder.Code != 503 {
		t.Fatal("public listener bypassed shared readiness", recorder.Code)
	}
	// Construction uses real, provisioned SQLite stores and exact key mappings.
	// No 120s replay warmup is skipped, and no signed business exchange is claimed.
	if runtime.Ready(t.Context()) == nil {
		t.Fatal("unstarted/warming runtime ready")
	}
	// Exercise actual HTTPS/QUIC socket ownership against the provisioned stores.
	// Public traffic must still fail closed throughout replay recovery.
	service, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	defer service.Close()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	check(err)
	defer packet.Close()
	frontend, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	defer frontend.Close()
	processContext, stopProcess := context.WithCancel(t.Context())
	defer stopProcess()
	done := make(chan error, 1)
	go func() { done <- serveIngress(processContext, runtime, public, service, packet, frontend, nil) }()
	trust, _, err := tlsfiles.LoadRoots(t.Context(), obj(v, "auth")["service_ca_file"].(string))
	check(err)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust, ServerName: "gateway.example.com"}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request, err := http.NewRequestWithContext(t.Context(), "GET", "https://"+frontend.Addr().String()+"/api/hello", nil)
	check(err)
	request.Host = "gateway.example.com:8443"
	response, err := client.Do(request)
	check(err)
	check(response.Body.Close())
	if response.StatusCode != 503 {
		t.Fatal("process bypassed durable replay recovery", response.StatusCode)
	}
	stopProcess()
	select {
	case err := <-done:
		check(err)
	case <-time.After(5 * time.Second):
		t.Fatal("actual ingress process did not stop")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	check(runtime.Shutdown(ctx))
	if _, err := sources.Health(t.Context()); err != nil {
		t.Fatal("runtime closed borrowed sources", err)
	}
	check(sources.Close())
}
