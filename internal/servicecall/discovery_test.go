package servicecall

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/registry"
)

func TestDiscoveryUsesCurrentMTLSGrantPolicyAndActivatedMounts(t *testing.T) {
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			s := newStateFixture(t, CallerLimit{PerSecond: 100, Burst: 100})
			routes, err := registry.New(registry.Config{Services: map[string]registry.ServiceConfig{
				targetID: {AllowedPaths: []string{"/api"}, Rollout: registry.Rollout{Stable: "v1"}},
			}})
			must(t, err)
			capabilities := append(v1.BaselineCapabilities(), "mount_discovery")
			reg := v1.Register{Type: "register", ProtocolVersion: 1, Capabilities: capabilities, RequiredCapabilities: capabilities,
				ServiceID: targetID, InstanceID: "target-1", Version: "v1", Paths: []string{"/api"},
				Mounts: map[string]string{"api": "/api"}, PathMode: "strip", MaxConcurrentRequests: 4}
			registered, err := routes.RegisterAuthorized(reg, registry.QUIC)
			must(t, err)
			_, err = routes.BindTransport(registered.Session, reg, registry.QUIC)
			must(t, err)
			must(t, routes.SetReady(registered.Session, true))
			s.config.Routes = routes

			// A user-only POST rule allows discovery without forwarding user context.
			access := stateRules()
			access.Policies[0].AllowBackground = false
			access.Policies[0].AllowUserContext = true
			_, err = s.store.ReplaceAccess(t.Context(), stateChange(t, s.store), access)
			must(t, err)
			configured, err := NewServer(s.config)
			must(t, err)
			server := httptest.NewUnstartedServer(configured.Handler)
			server.TLS = configured.TLSConfig
			server.EnableHTTP2 = protocol == "HTTP/2.0"
			server.StartTLS()
			t.Cleanup(server.Close)
			transport := &http.Transport{TLSClientConfig: s.f.clientTLS, ForceAttemptHTTP2: server.EnableHTTP2}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport}

			path := discoveryPrefix + targetID
			request := func(method, path, grant string, body io.Reader) *http.Request {
				req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, body)
				must(t, err)
				req.Host = "gateway.test:9443"
				if grant != "" {
					req.Header.Set("X-Outgate-Deployment-Grant-ID", grant)
				}
				return req
			}
			for _, tc := range []struct {
				method, path, grant, body string
				status                    int
			}{
				{"GET", path, "", "", 403},
				{"GET", path, strings.Repeat("a", 22), "", 403},
				{"GET", discoveryPrefix + "other", s.grant.GrantID, "", 403},
				{"GET", discoveryPrefix + "%72eceiver", s.grant.GrantID, "", 404},
				{"GET", path + "?query=1", s.grant.GrantID, "", 400},
				{"GET", path, s.grant.GrantID, "body", 400},
				{"POST", path, s.grant.GrantID, "", 405},
			} {
				req := request(tc.method, tc.path, tc.grant, strings.NewReader(tc.body))
				resp := send(t, client, req, tc.status)
				must(t, resp.Body.Close())
			}

			get := func() v1.DiscoveryResponse {
				t.Helper()
				resp := send(t, client, request("GET", path, s.grant.GrantID, nil), 200)
				defer resp.Body.Close()
				if resp.Proto != protocol || resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Cache-Control") != "no-store" {
					t.Fatal("unexpected discovery response metadata", resp.Proto, resp.Header)
				}
				data, err := io.ReadAll(resp.Body)
				must(t, err)
				result, err := v1.DecodeDiscoveryResponse(data)
				must(t, err)
				return result
			}
			before := get()
			if before.ServiceID != targetID || len(before.Mounts) != 0 {
				t.Fatal("inactive mount was published", before)
			}
			must(t, routes.ActivateAuthorized(targetID, "/api", routes.Revision()))
			after := get()
			if after.RouteRevision <= before.RouteRevision || len(after.Mounts) != 1 || after.Mounts["api"] != (v1.DiscoveryMount{Path: "/api", PathMode: "strip"}) {
				t.Fatal("activated mount or route revision missing", after)
			}

			_, err = s.store.ReplaceAccess(t.Context(), stateChange(t, s.store), controlstate.AccessSnapshot{})
			must(t, err)
			send(t, client, request("GET", path, s.grant.GrantID, nil), 403)
			change := stateChange(t, s.store)
			_, err = s.store.ReplaceAccess(t.Context(), change, access)
			must(t, err)
			change = stateChange(t, s.store)
			_, err = s.store.Revoke(t.Context(), controlstate.Command{OperationID: change.OperationID, Actor: change.Actor, ExpectedRevision: change.ExpectedRevision, Reason: change.Reason, Target: controlstate.Target{ServiceID: callerID, Kind: "grant_id", Value: s.grant.GrantID}})
			must(t, err)
			send(t, client, request("GET", path, s.grant.GrantID, nil), 403)
			if s.keyCalls.Load() != 0 || s.resolveCalls.Load() != 0 || s.f.calls.Load() != 0 || s.f.replay.count() != 0 {
				t.Fatal("discovery entered the signed business path")
			}
		})
	}
}
