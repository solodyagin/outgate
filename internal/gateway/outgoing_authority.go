package gateway

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/peeridentity"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/servicecall"
)

var ErrOutgoingPublication = errors.New("outgate: outgoing authority publication unavailable")

// OutgoingPublication binds one trusted deployment to its publisher files.
// The checkpoint lives outside the directory restored with evidence snapshots.
type OutgoingPublication struct {
	Caller, Instance, Origin, GatewayOwner, SigningKeyID string
	Checkpoint, Directory                                string
	Epoch                                                [32]byte
}

type outgoingPublicationSource struct {
	store       *controlstate.Store
	routes      *registry.Registry
	keys        func(context.Context, string, string, string) (servicecall.AcceptedKey, error)
	health      func(context.Context) (time.Time, error)
	authorities []string
	callers     map[string]servicecall.CallerLimit
	delegated   bool
}

// These JSON records are the protected local profile consumed by service-template.
type outgoingEvidence struct {
	Epoch           string         `json:"epoch"`
	Revision        v1.U64         `json:"revision"`
	ObservedAt      time.Time      `json:"observed_at"`
	ValidUntil      time.Time      `json:"valid_until"`
	Caller          string         `json:"caller"`
	Instance        string         `json:"instance"`
	Version         string         `json:"version"`
	Origin          string         `json:"origin"`
	GatewayOwner    string         `json:"gateway_owner"`
	Generation      v1.U64         `json:"credential_generation"`
	SPKI            string         `json:"spki_sha256"`
	Serial          string         `json:"certificate_serial"`
	GrantID         string         `json:"grant_id"`
	GrantNotAfter   time.Time      `json:"grant_not_after"`
	SigningKeyID    string         `json:"signing_key_id"`
	SigningNotAfter time.Time      `json:"signing_key_not_after"`
	Role            string         `json:"role"`
	Enabled         bool           `json:"enabled"`
	Rules           []outgoingRule `json:"rules"`
}

type outgoingRule struct {
	Target    string `json:"target"`
	Method    string `json:"method"`
	Prefix    string `json:"prefix"`
	Delegated bool   `json:"delegated,omitempty"`
	Discovery bool   `json:"discovery,omitempty"`
	Deny      bool   `json:"deny,omitempty"`
}

// PublishOutgoingAuthority takes one bounded observation from the running
// gateway. The deployment scheduler can call it every second. A failure
// leaves any previous evidence to expire at its original deadline.
func (r *Runtime) PublishOutgoingAuthority(ctx context.Context, config OutgoingPublication) (result error) {
	if ctx == nil || r.outgoing == nil || !r.outgoing.valid(config) {
		return ErrOutgoingPublication
	}
	r.mu.Lock()
	if !r.started || r.stopping || r.active >= r.maxRequests {
		r.mu.Unlock()
		return ErrOutgoingPublication
	}
	r.active++
	r.handlers.Add(1)
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.active--; r.mu.Unlock(); r.handlers.Done() }()
	defer func() {
		if recover() != nil {
			result = ErrOutgoingPublication
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := r.ready(ctx); err != nil {
		return ErrOutgoingPublication
	}
	return publishOutgoingFiles(ctx, config, func() (outgoingEvidence, func() bool, error) {
		return r.outgoing.observe(ctx, config, func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return !r.stopping && r.httpServing
		})
	})
}

func (s *outgoingPublicationSource) valid(c OutgoingPublication) bool {
	u, err := url.Parse(c.Origin)
	_, caller := s.callers[c.Caller]
	return err == nil && caller && u.Scheme == "https" && c.Origin == "https://"+u.Host && u.Host == strings.ToLower(u.Host) && u.Port() != "443" &&
		(slices.Contains(s.authorities, u.Host) || u.Port() == "" && slices.Contains(s.authorities, net.JoinHostPort(u.Hostname(), "443"))) &&
		peeridentity.ValidID(c.Instance, 128) && peeridentity.ValidID(c.GatewayOwner, 64) && peeridentity.ValidID(c.SigningKeyID, 128)
}

func (s *outgoingPublicationSource) validPublications(ctx context.Context, configs []OutgoingPublication, controlEpoch, replayEpoch [32]byte) bool {
	if len(configs) == 0 {
		return true
	}
	if ctx == nil || s.keys == nil || len(configs) > 256 {
		return false
	}
	type files struct{ directory, checkpoint string }
	paths := make([]files, 0, len(configs))
	epochs := map[[32]byte]bool{controlEpoch: true, replayEpoch: true}
	for _, c := range configs {
		if ctx.Err() != nil || epochs[c.Epoch] || !s.valid(c) || !validOutgoingFiles(c) {
			return false
		}
		if _, err := readOutgoingCheckpoint(c); err != nil {
			return false
		}
		directory, checkpoint, err := resolveOutgoingPaths(c.Directory, c.Checkpoint)
		if err != nil {
			return false
		}
		for _, other := range paths {
			if !checkpointOutside(other.checkpoint, checkpoint) || !checkpointOutside(other.directory, directory) || !checkpointOutside(directory, other.directory) ||
				!checkpointOutside(other.directory, checkpoint) || !checkpointOutside(directory, other.checkpoint) {
				return false
			}
		}
		key, err := s.keys(ctx, httpsig.Call, c.Caller, c.SigningKeyID)
		if err != nil || !usableOutgoingKey(key, c.SigningKeyID) {
			return false
		}
		epochs[c.Epoch] = true
		paths = append(paths, files{directory, checkpoint})
	}
	return ctx.Err() == nil
}

func (r *Runtime) runOutgoingPublication(ctx context.Context, config OutgoingPublication) {
	defer r.handlers.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		_ = r.PublishOutgoingAuthority(ctx, config)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *outgoingPublicationSource) observe(ctx context.Context, c OutgoingPublication, serving func() bool) (outgoingEvidence, func() bool, error) {
	observed := time.Now()
	view, err := s.store.ReadOutgoingAccess(ctx, c.Instance, c.SigningKeyID)
	if err != nil || view.Grant.ServiceID != c.Caller {
		return outgoingEvidence{}, nil, ErrOutgoingPublication
	}
	role, err := s.routes.OutgoingRole(c.Caller, c.Instance, view.Grant.Version)
	if err != nil {
		return outgoingEvidence{}, nil, ErrOutgoingPublication
	}
	key, err := s.keys(ctx, httpsig.Call, c.Caller, c.SigningKeyID)
	if err != nil || !usableOutgoingKey(key, c.SigningKeyID) {
		return outgoingEvidence{}, nil, ErrOutgoingPublication
	}
	keyHard, keyDigest := key.NotAfter, sha256.Sum256(key.Key.Secret)
	until, err := fresh(ctx, s.health)
	if err != nil {
		return outgoingEvidence{}, nil, ErrOutgoingPublication
	}
	until = earliestOutgoingDeadline(until, observed.Add(5*time.Second), view.Grant.ExpiresAt)
	rules, err := outgoingRules(view.Access, c.Caller, s.delegated)
	if err != nil {
		return outgoingEvidence{}, nil, err
	}
	return outgoingEvidence{
		ObservedAt: observed, ValidUntil: until, Caller: c.Caller, Instance: c.Instance, Version: view.Grant.Version,
		Origin: c.Origin, GatewayOwner: c.GatewayOwner, Generation: v1.U64(view.Grant.CredentialGeneration), SPKI: view.Peer.SPKI,
		Serial: view.Peer.CertificateSerial, GrantID: view.Grant.GrantID, GrantNotAfter: view.Grant.ExpiresAt,
		SigningKeyID: c.SigningKeyID, SigningNotAfter: keyHard, Role: role, Enabled: true, Rules: rules,
	}, func() bool {
		if !serving() || ctx.Err() != nil || !time.Now().Before(keyHard) {
			return false
		}
		accepted, err := s.keys(ctx, httpsig.Call, c.Caller, c.SigningKeyID)
		if err != nil || !usableOutgoingKey(accepted, c.SigningKeyID) || accepted.NotAfter.Before(keyHard) || sha256.Sum256(accepted.Key.Secret) != keyDigest || s.store.CheckOutgoingAccess(ctx, view) != nil {
			return false
		}
		current, err := s.routes.OutgoingRole(c.Caller, c.Instance, view.Grant.Version)
		return err == nil && current == role && serving() && ctx.Err() == nil && time.Now().Before(until)
	}, nil
}

func usableOutgoingKey(key servicecall.AcceptedKey, id string) bool {
	return key.Key.ID == id && len(key.Key.Secret) >= 32 && len(key.Key.Secret) <= 4096 && time.Now().Before(key.NotAfter)
}

func earliestOutgoingDeadline(first time.Time, others ...time.Time) time.Time {
	for _, other := range others {
		if other.Before(first) {
			first = other
		}
	}
	return first
}

func outgoingRules(access controlstate.AccessSnapshot, caller string, delegated bool) ([]outgoingRule, error) {
	rules := make([]outgoingRule, 0)
	targets := make(map[string]bool)
	for _, policy := range access.Policies {
		if policy.Caller != caller {
			continue
		}
		if !targets[policy.Target] {
			targets[policy.Target] = true
			rules = append(rules, outgoingRule{Target: policy.Target, Method: http.MethodGet, Discovery: true})
			if len(rules) > 256 {
				return nil, ErrOutgoingPublication
			}
		}
		for _, prefix := range policy.Paths {
			for _, method := range policy.Methods {
				if !outgoingMethod(method) {
					continue
				}
				if policy.AllowBackground {
					rules = append(rules, outgoingRule{Target: policy.Target, Method: method, Prefix: prefix})
				}
				if delegated && policy.AllowUserContext {
					rules = append(rules, outgoingRule{Target: policy.Target, Method: method, Prefix: prefix, Delegated: true})
				}
				if len(rules) > 256 {
					return nil, ErrOutgoingPublication
				}
			}
		}
	}
	for _, policy := range access.InternalOnly {
		if !targets[policy.Target] || slices.Contains(policy.Callers, caller) {
			continue
		}
		for _, prefix := range policy.Paths {
			for _, method := range policy.Methods {
				if !outgoingMethod(method) {
					continue
				}
				rules = append(rules, outgoingRule{Target: policy.Target, Method: method, Prefix: prefix, Deny: true})
				if len(rules) > 256 {
					return nil, ErrOutgoingPublication
				}
			}
		}
	}
	return rules, nil
}

func outgoingMethod(method string) bool {
	return v1.ValidateHTTPRequestMetadata(method, "outgate", "/", []v1.Header{}) == nil
}
