package servicecall

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
)

// Consume the published SDK against the actual native gateway handler and both
// durable databases. No manual wire decode/Apply or local module replacement.
func TestCredentialSynchronizerNativeGatewayDurableRecipient(t *testing.T) {
	f := newCredentialFixture(t, nil)
	var mu sync.Mutex
	var fulls []bool
	f.observe = func(r *http.Request) {
		if r.URL.Query().Get("scope") != "credential" || r.Header.Get("X-Outgate-Deployment-Grant-ID") == "" {
			t.Error("unbound credential request")
		}
		mu.Lock()
		fulls = append(fulls, r.URL.Query().Get("cursor") == "")
		mu.Unlock()
	}
	address, _, _ := f.server(t, false)
	c := revocation.CredentialSQLiteConfig{Path: filepath.Join(t.TempDir(), "recipient.db"), ServiceID: callerID, Epoch: [32]byte{1}, Owners: []string{callerID, targetID}, Capacity: 128, MaxBatch: 128}
	must(t, revocation.InitializeCredentialSQLite(t.Context(), c))
	recipient, err := revocation.OpenCredentialSQLite(t.Context(), c)
	must(t, err)
	t.Cleanup(func() { must(t, recipient.Close()) })
	config := revocation.CredentialSyncConfig{Store: recipient, Endpoint: address + "/outgate/revocations", TrustDomain: f.config.TrustDomain, ServerRoots: f.f.clientTLS.RootCAs, Certificate: f.f.clientTLS.Certificates[0], GrantID: f.grant.GrantID, CredentialExpiresAt: f.grant.ExpiresAt}
	source, err := revocation.NewCredentialSynchronizer(t.Context(), config)
	must(t, err)
	shutdown := func(s *revocation.CredentialSynchronizer) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		must(t, s.Shutdown(ctx))
	}
	t.Cleanup(func() { shutdown(source) })
	target := revocation.CredentialEntry{Kind: "hmac_key_id", ServiceID: targetID, Value: "signing-1"}
	must(t, source.Sync(t.Context()))
	_, err = recipient.CheckCredential(t.Context(), target)
	must(t, err)
	credentialRevoke(t, f, controlstate.Target{Kind: target.Kind, ServiceID: target.ServiceID, Value: target.Value})
	credentialRevoke(t, f, controlstate.Target{Kind: "hmac_key_id", ServiceID: "foreign", Value: "hidden"})
	must(t, source.Sync(t.Context()))
	if _, err = recipient.CheckCredential(t.Context(), target); !errors.Is(err, revocation.ErrCredentialRevoked) {
		t.Fatal("durable source Delta did not revoke recipient", err)
	}
	position, err := recipient.Position(t.Context())
	must(t, err)
	if position.Cursor != 2 || position.FullRequired {
		t.Fatal("filtered foreign event changed continuity")
	}
	must(t, source.Sync(t.Context())) // Heartbeat.
	f.allowed.Store(false)
	if err = source.Sync(t.Context()); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("current gateway policy deny accepted")
	}
	if _, err = recipient.CheckCredential(t.Context(), target); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("failed fetch retained credential freshness")
	}
	f.allowed.Store(true)
	must(t, source.Sync(t.Context())) // Fresh Full; retain permanent revoke.
	if _, err = recipient.CheckCredential(t.Context(), target); !errors.Is(err, revocation.ErrCredentialRevoked) {
		t.Fatal("Full recovery lost permanent tombstone")
	}
	shutdown(source)
	must(t, recipient.Close())
	reopened, err := revocation.OpenCredentialSQLite(t.Context(), c)
	must(t, err)
	t.Cleanup(func() { must(t, reopened.Close()) })
	if _, err = reopened.CheckCredential(t.Context(), target); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("reopen reused old freshness")
	}
	config.Store = reopened
	next, err := revocation.NewCredentialSynchronizer(t.Context(), config)
	must(t, err)
	t.Cleanup(func() { shutdown(next) })
	must(t, next.Sync(t.Context()))
	if _, err = reopened.CheckCredential(t.Context(), target); !errors.Is(err, revocation.ErrCredentialRevoked) {
		t.Fatal("reopen Full lost durable revoke")
	}
	// The old handle cannot invalidate a new source owner.
	shutdown(source)
	other := target
	other.Value = "unrevoked"
	_, err = reopened.CheckCredential(t.Context(), other)
	must(t, err)
	credentialRevoke(t, f, controlstate.Target{Kind: "grant_id", ServiceID: callerID, Value: f.grant.GrantID})
	if err = next.Sync(t.Context()); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("revoked mTLS-bound public grant accepted")
	}
	if _, err = reopened.CheckCredential(t.Context(), other); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("grant failure retained old allow")
	}
	// Rotation is explicit: join the old owner, use a newly issued mTLS-bound
	// grant, and recover with Full without deleting previously known tombstones.
	shutdown(next)
	issued, err := f.store.IssueGrant(t.Context(), stateChange(t, f.store), f.grant.GrantBinding)
	must(t, err)
	config.GrantID = issued.Record.GrantID
	config.CredentialExpiresAt = issued.Record.ExpiresAt
	rotated, err := revocation.NewCredentialSynchronizer(t.Context(), config)
	must(t, err)
	t.Cleanup(func() { shutdown(rotated) })
	must(t, rotated.Sync(t.Context()))
	if _, err = reopened.CheckCredential(t.Context(), target); !errors.Is(err, revocation.ErrCredentialRevoked) {
		t.Fatal("grant rotation erased permanent revoke")
	}
	_, err = reopened.CheckCredential(t.Context(), other)
	must(t, err)
	mu.Lock()
	defer mu.Unlock()
	expected := []bool{true, false, false, false, true, true, false, true}
	if len(fulls) != len(expected) {
		t.Fatal("wrong attempt count", len(fulls))
	}
	for i := range expected {
		if fulls[i] != expected[i] {
			t.Fatal("wrong Full/Delta sequence", fulls)
		}
	}
}
