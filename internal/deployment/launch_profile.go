package deployment

import (
	"maps"
	"slices"
	"strings"

	"github.com/solodyagin/outgate/internal/config"
)

// LaunchCoverageError reports configured fields whose production consumers
// are missing. Paths contain schema names, with * for map keys and [] for
// array elements. They never contain values, service IDs or secret references.
type LaunchCoverageError struct {
	Fields []string
}

func (e *LaunchCoverageError) Error() string {
	return "outgate: production launch settings are not wired: " + strings.Join(e.Fields, ", ")
}

// CheckProductionLaunch checks coverage for a complete gateway deployment.
// The shared-ingress component remains available for independent composition.
// Run this check before loading sources, opening stores or binding listeners.
func CheckProductionLaunch(document *config.Document) error {
	if document == nil || document.Mode() != "production" {
		return ErrProfile
	}
	values := document.Values()
	if len(values) == 0 {
		return ErrProfile
	}
	// These production requirements apply even if a default or an omitted
	// section kept them out of the parsed document.
	blocked := map[string]struct{}{
		"deployment.startup_grace": {},
		"audit":                    {},
		"server.min_upload_rate_bytes_per_second": {},
	}
	productionLaunchFields.collect(values, "", blocked)
	if len(blocked) != 0 {
		return &LaunchCoverageError{Fields: slices.Sorted(maps.Keys(blocked))}
	}
	return nil
}

type launchFields map[string]launchFields

func newLaunchFields(paths string) launchFields {
	root := make(launchFields)
	for _, path := range strings.Fields(paths) {
		fields := root
		for _, name := range strings.Split(path, ".") {
			if fields[name] == nil {
				fields[name] = make(launchFields)
			}
			fields = fields[name]
		}
	}
	return root
}

func (fields launchFields) collect(value any, path string, blocked map[string]struct{}) {
	switch value := value.(type) {
	case map[string]any:
		if len(fields) == 0 {
			blocked[path] = struct{}{}
			return
		}
		for key, child := range value {
			next, known := fields[key]
			if wildcard, ok := fields["*"]; !known && ok {
				key, next, known = "*", wildcard, true
			}
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if !known {
				blocked[childPath] = struct{}{}
				continue
			}
			next.collect(child, childPath, blocked)
		}
	case []any:
		if element, ok := fields["[]"]; ok {
			for _, child := range value {
				element.collect(child, path+"[]", blocked)
			}
			return
		}
		if len(fields) != 0 {
			blocked[path] = struct{}{}
			return
		}
		for _, child := range value {
			// Leaf arrays owned by existing binders hold scalar values only.
			switch child.(type) {
			case map[string]any, []any:
				blocked[path] = struct{}{}
				return
			}
		}
	default:
		if len(fields) != 0 || !supportedLaunchSelection(path, value) {
			blocked[path] = struct{}{}
		}
	}
}

func supportedLaunchSelection(path string, value any) bool {
	switch path {
	case "tunnel.quic.enabled":
		return value == true
	case "tunnel.wss.enabled", "security.browser.service_workers_enabled":
		return value == false
	case "storage.control.driver", "storage.replay.driver":
		return value == "sqlite"
	default:
		return true
	}
}

// Coverage belongs to the full launch composition. A parser, fixed wire limit,
// independent provider, or reusable component alone does not consume a setting
// that still needs an explicit launch binding. List leaves so that adding a
// field under an already mapped section requires a corresponding decision.
var productionLaunchFields = newLaunchFields(`
	deployment.mode
	server.https_addr
	server.tls.cert_file
	server.tls.key_file
	server.allowed_authorities
	server.read_header_timeout
	server.max_header_bytes
	server.max_header_fields
	server.max_request_line_bytes
	upstream.url
	upstream.ca_file
	frontend_override.enabled
	frontend_override.service_id

	auth.mode
	auth.service_ca_file
	auth.service_trust_domain

	tunnel.quic.enabled
	tunnel.quic.addr
	tunnel.quic.keepalive_interval
	tunnel.quic.idle_timeout
	tunnel.wss.enabled
	tunnel.tls.cert_file
	tunnel.tls.key_file
	tunnel.connect_timeout
	tunnel.tls_handshake_timeout
	tunnel.register_timeout
	tunnel.max_control_message_bytes
	tunnel.max_paths_per_instance
	tunnel.max_versions_per_service
	tunnel.max_inflight_per_tunnel
	tunnel.max_tunnels
	tunnel.shared_paths

	services.*.allowed_paths
	services.*.rollout.stable_version
	services.*.rollout.canary_version
	services.*.rollout.canary_percent
	services.*.instance_routing.strategy
	services.*.instance_routing.preempt
	services.*.instance_routing.recovery_hold_down
	services.*.instance_routing.readiness.interval
	services.*.instance_routing.readiness.timeout
	services.*.instance_routing.readiness.status_timeout
	services.*.instance_routing.readiness.healthy_threshold
	services.*.instance_routing.readiness.unhealthy_threshold
	services.*.instance_routing.versions.*.instance_order

	interservice.https_addr
	interservice.allowed_authorities
	interservice.tls.cert_file
	interservice.tls.key_file
	interservice.tls.client_ca_file
	interservice.trusted_attributes.*
	interservice.callers.*.keys.[].key_id
	interservice.callers.*.keys.[].secret_file
	interservice.callers.*.keys.[].secret_env
	interservice.recipients.*.active_key_id
	interservice.recipients.*.keys.[].key_id
	interservice.recipients.*.keys.[].secret_file
	interservice.recipients.*.keys.[].secret_env
	interservice.replay_cache_max_entries
	interservice.replay_max_entries_per_caller
	interservice.caller_rate_per_second
	interservice.caller_burst

	routing.strategy
	routing.reserved_api_prefixes
	routing.response_header_timeout
	routing.body_idle_timeout
	routing.request_timeout
	routing.shutdown_timeout
	routing.max_request_body_bytes
	routing.max_response_body_bytes

	storage.control.driver
	storage.control.path
	storage.control.journal_mode
	storage.control.synchronous
	storage.replay.driver
	storage.replay.path
	storage.replay.journal_mode
	storage.replay.synchronous
	storage.replay.namespace
	storage.replay.recovery_barrier

	security.browser.allowed_origins
	security.browser.api_inline_mime_types
	security.browser.cookie_owners.*
	security.browser.cookie_policies.*.paths
	security.browser.cookie_policies.*.domains
	security.browser.cookie_policies.*.same_site
	security.browser.frontend_csp
	security.browser.service_workers_enabled
	security.rate_limits.signed_per_second
	security.rate_limits.signed_burst
	security.rate_limits.registrations_per_service_per_minute
	security.rate_limits.registrations_per_ip_per_minute
	security.resource_limits.external_connections
	security.resource_limits.connections_per_ip
	security.resource_limits.streams
	security.resource_limits.streams_per_session
	security.resource_limits.tunnels_per_service
	security.resource_limits.buffer_bytes_global
	security.resource_limits.buffer_bytes_per_service
	security.resource_limits.buffer_bytes_per_tunnel
	security.resource_limits.concurrency_per_target
`)
