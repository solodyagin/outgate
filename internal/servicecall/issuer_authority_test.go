package servicecall

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/resourcebudget"
)

func installIssuerAuthority(t *testing.T, f *revocationFixture, issuer string) (*controlstate.IssuerPublicationAuthority, func(bool)) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "issuer.json")
	epoch := [32]byte{7}
	bound := time.Now().UTC().Truncate(time.Second).Add(20 * time.Minute)
	profiles := map[string]controlstate.IssuerPublicationProfile{issuer: {
		Epoch: epoch, MinimumRevision: 3, SessionPublishers: []string{callerID}, KeyPublishers: []string{callerID}, MaxRetiredKeys: 8,
	}}
	setHealthy := func(healthy bool) {
		t.Helper()
		if !healthy {
			must(t, os.Remove(path))
			return
		}
		now := time.Now().UTC()
		data, err := json.Marshal(map[string]any{
			"issuer": issuer, "epoch": hex.EncodeToString(epoch[:]), "revision": "3",
			"observed_at": now, "valid_until": now.Add(5 * time.Second),
			"sessions_not_after": bound, "assertions_not_after": bound,
			"retired_keys": []map[string]any{{"key_id": "issuer-1", "retired_at": bound.Add(-time.Hour)}},
		})
		must(t, err)
		tmp, err := os.CreateTemp(root, "attestation-")
		must(t, err)
		_, err = tmp.Write(data)
		must(t, err)
		must(t, tmp.Sync())
		must(t, tmp.Close())
		must(t, os.Rename(tmp.Name(), path))
	}
	setHealthy(true)
	cfg := controlstate.IssuerMetadataConfig{Path: filepath.Join(root, "checkpoint.db"), Epoch: [32]byte{8}, Files: map[string]string{issuer: path}}
	must(t, controlstate.InitializeIssuerMetadata(t.Context(), cfg, profiles))
	source, err := controlstate.OpenIssuerMetadataSource(t.Context(), cfg, profiles)
	must(t, err)
	t.Cleanup(func() { must(t, source.Close()) })
	a, err := controlstate.NewIssuerPublicationAuthority(controlstate.IssuerPublicationAuthorityConfig{MaxActive: 4, Profiles: profiles, Observe: source.Observe})
	must(t, err)
	f.config.SessionRevocations.Authorize = nil
	f.config.SessionRevocations.Authority = a
	f.config.Revocations.PublicationHealth = a
	t.Cleanup(a.Close)
	return a, setHealthy
}

func TestIssuerAuthorityPOSTAndReadHealthThroughActualSDK(t *testing.T) {
	f := newPublicationFixture(t)
	a, setHealthy := installIssuerAuthority(t, f, revocationIssuer)
	address, client, _ := f.server(t, true)
	publisher := sdkPublisher(t, f, address)
	recipient, _ := syncRecipient(t, [32]byte{1})
	syncer := endpointSynchronizer(t, syncEndpointConfig(f, address, recipient))
	must(t, syncer.Sync(t.Context()))
	identity := syncIdentity()
	_, err := recipient.CheckUser(t.Context(), identity)
	must(t, err)
	doc := publicationDocument(t, f)
	doc.Kind = "issuer_key"
	doc.Value = identity.KeyID
	// Metadata bounds, not request TTL, determine minimum retention.
	short := doc
	short.ExpiresAt = short.ExpiresAt - 55*60
	_, err = publisher.Publish(t.Context(), publicationKey(t), short)
	sdkPublicationError(t, err, 400, "invalid_request")
	active := doc
	active.Value = "not-permanently-retired"
	_, err = publisher.Publish(t.Context(), publicationKey(t), active)
	sdkPublicationError(t, err, 400, "invalid_request")
	key := publicationKey(t)
	receipt, err := publisher.Publish(t.Context(), key, doc)
	must(t, err)
	must(t, syncer.Sync(t.Context()))
	if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
		t.Fatal("retired key did not reach recipient", err)
	}
	setHealthy(false)
	_, err = publisher.Publish(t.Context(), key, doc)
	sdkPublicationError(t, err, 503, "unavailable")
	decodeRevocations(t, client, f.request(t, address, "scope=user"), 503)
	if err := syncer.Sync(t.Context()); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("failed issuer health refreshed recipient", err)
	}
	if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("stale publisher dependency remained usable", err)
	}
	if _, err := a.HealthAll(t.Context()); !errors.Is(err, controlstate.ErrUnavailable) {
		t.Fatal("failed publisher source remained ready", err)
	}
	setHealthy(true)
	again, err := publisher.Publish(t.Context(), key, doc)
	must(t, err)
	if receipt != again {
		t.Fatal("health recovery changed original operation")
	}
	must(t, syncer.Sync(t.Context()))
	if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
		t.Fatal("fresh full recovery lost permanent revoke", err)
	}
}

func TestIssuerAuthorityRequiresConsistentExplicitEndpointHealth(t *testing.T) {
	f := newPublicationFixture(t)
	a, _ := installIssuerAuthority(t, f, revocationIssuer)
	f.config.SessionRevocations.Authorize = func(context.Context, Peer, controlstate.GrantRecord, controlstate.UserRevocation) (controlstate.PublisherPolicy, error) {
		return controlstate.PublisherPolicy{}, nil
	}
	if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
		t.Fatal("mixed authority override accepted", err)
	}
	f.config.SessionRevocations.Authorize = nil
	f.config.Revocations.PublicationHealth = nil
	if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
		t.Fatal("write authority enabled with unchecked GET health", err)
	}
	f.config.Revocations.PublicationHealth = a
	a.Close()
	if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
		t.Fatal("closed authority accepted", err)
	}
}

// Keep two real caller HTTP/2 streams open while publishing a session revoke.
// The recipient transport is controlled; this proves gateway termination and
// sibling isolation at the existing signed SSE listener.
func TestIssuerMetadataPublicationTerminatesSignedSSE(t *testing.T) {
	const issuer = "https://issuer.test"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	f := newRevocationFixture(t, func(c *controlstate.Config) {
		c.UserRevocations.Principals[callerID] = []string{issuer}
		c.UserRevocations.Recipients[callerID] = []string{issuer}
		c.UserRevocations.Recipients[targetID] = []string{issuer}
	})
	rules := stateRules()
	rules.Policies[0].AllowUserContext = true
	_, err = f.store.ReplaceAccess(t.Context(), stateChange(t, f.store), rules)
	must(t, err)
	config := f.config
	config.SessionRevocations = &SessionRevocationConfig{
		Store: f.store, MaxActive: 1, GlobalRate: GlobalRate{PerSecond: 100, Burst: 100},
		Callers: map[string]CallerLimit{callerID: {PerSecond: 100, Burst: 100}},
	}
	config.Issuer = streamIssuerFromJWKS(t, key)
	config.Authenticate, config.Authorize = nil, nil
	config.Renewal, err = NewSecurityRenewal(RenewalOptions{MaxActive: 2, Interval: 50 * time.Millisecond, Timeout: 250 * time.Millisecond})
	must(t, err)
	config.Streams, err = resourcebudget.NewStreams(resourcebudget.StreamLimits{Total: 2, PerSession: 1})
	must(t, err)
	config.Resolve = func(_ context.Context, _ registry.Decision) (Recipient, error) {
		return Recipient{Key: f.f.recipient, Transport: transport{handle: f.f.selected, send: func(r *http.Request) (*http.Response, error) {
			f.f.calls.Add(1)
			_ = r.Body.Close()
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}},
				ContentLength: -1, Body: &pacedBody{ctx: r.Context(), delay: 30 * time.Millisecond, remaining: 100}}, nil
		}}}, nil
	}
	state := StateConfig{
		Store: f.store, Callers: map[string]CallerLimit{callerID: {PerSecond: 100, Burst: 100}}, CheckStoredUser: true,
		Keys: func(_ context.Context, leg, service, id string) (AcceptedKey, error) {
			if leg == httpsig.Call && service == callerID && id == f.f.call.ID {
				return AcceptedKey{Key: f.f.call, NotAfter: f.grant.ExpiresAt}, nil
			}
			if leg == httpsig.Gateway && service == targetID && id == f.f.recipient.ID {
				return AcceptedKey{Key: f.f.recipient, NotAfter: f.grant.ExpiresAt}, nil
			}
			return AcceptedKey{}, controlstate.ErrDenied
		},
	}
	f.config, err = BindStateAdmission(config, state)
	must(t, err)
	_, _ = installIssuerAuthority(t, f, issuer)
	address, client, server := f.server(t, true)
	start := func(sid string) (*http.Response, *bufio.Reader) {
		req := signedRequest(t, address, publicURI, callerID, 0, f.f.call)
		req.Header.Set("X-Outgate-Deployment-Grant-ID", f.grant.GrantID)
		signStreamUser(t, f.f, key, req, sid)
		res, err := client.Do(req)
		must(t, err)
		return res, bufio.NewReader(res.Body)
	}
	revoked, first := start("revoked-session")
	defer revoked.Body.Close()
	other, second := start("other-session")
	defer other.Body.Close()
	for _, response := range []*http.Response{revoked, other} {
		if response.StatusCode != 200 || response.ProtoMajor != 2 {
			t.Fatal("signed SSE admission failed", response.StatusCode, response.Proto)
		}
	}
	for _, reader := range []*bufio.Reader{first, second} {
		event := make([]byte, len("data: tick\n\n"))
		_, err := io.ReadFull(reader, event)
		must(t, err)
		if string(event) != "data: tick\n\n" {
			t.Fatal("initial SSE data missing")
		}
	}
	publisher := sdkPublisher(t, f, address)
	doc := publicationDocument(t, f)
	doc.Issuer, doc.Value = issuer, "revoked-session"
	_, err = publisher.Publish(t.Context(), publicationKey(t), doc)
	must(t, err)
	cut, err := io.ReadAll(first)
	if err == nil || errors.Is(err, context.DeadlineExceeded) || len(cut) >= 98*len("data: tick\n\n") {
		t.Fatal("revocation did not terminate active stream", err, len(cut))
	}
	if _, err := second.ReadString('\n'); err != nil {
		t.Fatal("revocation closed an unrelated session", err)
	}
	deny, _ := start("revoked-session")
	defer deny.Body.Close()
	if deny.StatusCode != http.StatusForbidden {
		t.Fatal("a new exchange for the revoked session was admitted", deny.StatusCode)
	}
	must(t, other.Body.Close())
	shutdown, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	must(t, ShutdownServer(shutdown, server))
	if f.f.calls.Load() != 2 || f.f.replay.count() != 2 || f.config.Renewal.Active() != 0 {
		t.Fatal("renewal retried dispatch or leaked an exchange")
	}
}
