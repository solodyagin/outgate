package deployment

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/solodyagin/outgate/internal/config"
)

func TestProductionLaunchReportsUnwiredSettingsBeforeSourceLoad(t *testing.T) {
	raw, err := os.ReadFile("../../docs/examples/gateway.production.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	err = CheckProductionLaunch(doc)
	var coverage *LaunchCoverageError
	if !errors.As(err, &coverage) {
		t.Fatalf("expected a launch coverage error, got %v", err)
	}
	for _, path := range []string{
		"server.min_upload_rate_bytes_per_second", "admin", "audit", "deployment.startup_grace",
		"security.sessions", "interservice.identity",
		"interservice.policies", "interservice.internal_only", "interservice.context_limits",
		"services.*.grant_permissions", "tunnel.wss.enabled", "tunnel.wss.addr",
		"security.rate_limits.target_per_second",
	} {
		if !slices.Contains(coverage.Fields, path) {
			t.Errorf("missing blocked path %s", path)
		}
	}
	for _, path := range []string{"tunnel.quic", "upstream", "services", "security.browser.cookie_owners", "security.browser.allowed_origins", "interservice.tls", "interservice.callers", "interservice.recipients", "storage.control", "storage.replay"} {
		for _, blocked := range coverage.Fields {
			if blocked == path || strings.HasPrefix(blocked, path+".") && path != "services" {
				t.Errorf("already wired setting reported as blocked: %s", blocked)
			}
		}
	}
	if !slices.IsSorted(coverage.Fields) || len(slices.Compact(slices.Clone(coverage.Fields))) != len(coverage.Fields) {
		t.Fatal("diagnostics must be sorted and unique")
	}
	for _, value := range []string{"my-service", "reports-service", "OUTGATE_", "/run/secrets", "gateway.example.com"} {
		if strings.Contains(err.Error(), value) {
			t.Error("launch diagnostic exposed a configuration value")
		}
	}
}

func TestLaunchCoverageChecksNestedFieldsAndBackendSelection(t *testing.T) {
	blocked := make(map[string]struct{})
	productionLaunchFields.collect(map[string]any{
		"tunnel": map[string]any{
			"quic": map[string]any{"enabled": false, "addr": ":7171"},
			"wss":  map[string]any{"enabled": false},
		},
		"storage": map[string]any{
			"replay": map[string]any{"driver": "postgres", "host": "db.example.com"},
		},
		"routing": map[string]any{"max_response_body_bytes": 1234, "new_setting": true},
		"interservice": map[string]any{
			"callers": map[string]any{
				"sensitive-instance": map[string]any{"keys": []any{
					map[string]any{"key_id": "sensitive-key", "secret_env": "CREDENTIAL", "new_setting": true},
				}},
			},
		},
	}, "", blocked)
	want := []string{"interservice.callers.*.keys[].new_setting", "routing.new_setting", "storage.replay.driver", "storage.replay.host", "tunnel.quic.enabled"}
	if len(blocked) != len(want) {
		t.Errorf("unexpected blocked field count: %d", len(blocked))
	}
	for _, path := range want {
		if _, ok := blocked[path]; !ok {
			t.Errorf("missing blocked path %s", path)
		}
	}
}

func TestProductionLaunchRequiresValidatedProductionDocument(t *testing.T) {
	if !errors.Is(CheckProductionLaunch(nil), ErrProfile) || !errors.Is(CheckProductionLaunch(&config.Document{}), ErrProfile) {
		t.Fatal("launch check accepted a missing or empty profile")
	}
	raw, err := os.ReadFile("../../docs/examples/gateway.development.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = CheckProductionLaunch(doc); !errors.Is(err, ErrProfile) {
		t.Fatal("production launch check accepted a development profile", err)
	}
}
