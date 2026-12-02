package servicecall

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
)

func syncRecipient(t *testing.T, epoch [32]byte) (*revocation.SQLite, revocation.SQLiteConfig) {
	t.Helper()
	c := revocation.SQLiteConfig{Path: filepath.Join(t.TempDir(), "recipient.db"), ServiceID: callerID, Epoch: epoch, Capacity: 128, MaxBatch: 128}
	must(t, revocation.InitializeSQLite(t.Context(), c))
	s, err := revocation.OpenSQLite(t.Context(), c)
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	return s, c
}
func syncEndpointConfig(f *revocationFixture, address string, recipient *revocation.SQLite) revocation.SyncConfig {
	return revocation.SyncConfig{Store: recipient, Endpoint: address + "/outgate/revocations", TrustDomain: f.config.TrustDomain, GrantID: f.grant.GrantID, ServerRoots: f.f.clientTLS.RootCAs, Certificate: f.f.clientTLS.Certificates[0], CredentialExpiresAt: f.grant.ExpiresAt}
}
func endpointSynchronizer(t *testing.T, c revocation.SyncConfig) *revocation.Synchronizer {
	t.Helper()
	s, err := revocation.NewSynchronizer(t.Context(), c)
	must(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		must(t, s.Shutdown(ctx))
	})
	return s
}
func syncIdentity() delegation.Identity {
	return delegation.Identity{Issuer: revocationIssuer, Subject: "user", Actor: targetID, Target: callerID, KeyID: "issuer-1", SessionID: "session-1", TokenID: "assertion-1", ExpiresAt: time.Now().Add(time.Hour)}
}
func awaitSyncCondition(t *testing.T, condition func() bool) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if condition() {
			return
		}
		select {
		case <-timer.C:
			t.Fatal("synchronization condition did not converge")
		case <-tick.C:
		}
	}
}
func nextSyncQuery(t *testing.T, queries <-chan string) url.Values {
	t.Helper()
	select {
	case raw := <-queries:
		q, err := url.ParseQuery(raw)
		must(t, err)
		return q
	case <-time.After(time.Second):
		t.Fatal("missing synchronization request")
		return nil
	}
}

func TestRevocationSynchronizerRealEndpointFullDeltaRecoveryAndReopen(t *testing.T) {
	for _, kind := range []string{"sid", "jti", "issuer_key"} {
		t.Run(kind, func(t *testing.T) {
			f := newRevocationFixture(t, nil)
			queries := make(chan string, 16)
			f.observe = func(r *http.Request) { queries <- r.URL.RawQuery }
			address, _, _ := f.server(t, false)
			recipient, storage := syncRecipient(t, [32]byte{1})
			c := syncEndpointConfig(f, address, recipient)
			s := endpointSynchronizer(t, c)
			identity := syncIdentity()
			if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrUnavailable) {
				t.Fatal("user admitted before network Full", err)
			}
			must(t, s.Sync(t.Context()))
			query := nextSyncQuery(t, queries)
			if query.Get("scope") != "user" || query.Has("cursor") || query.Has("epoch") {
				t.Fatal("initial synchronization did not request Full")
			}
			before, err := recipient.Position(t.Context())
			must(t, err)
			_, err = recipient.CheckUser(t.Context(), identity)
			must(t, err)
			value := identity.SessionID
			audience := ""
			if kind == "jti" {
				value = identity.TokenID
				audience = callerID
			}
			if kind == "issuer_key" {
				value = identity.KeyID
			}
			f.revoke(t, kind, revocationIssuer, value, audience)
			f.revoke(t, "sid", "https://other.example", "unrelated-session", "")
			must(t, s.Sync(t.Context()))
			query = nextSyncQuery(t, queries)
			if query.Get("cursor") != strconv.FormatUint(before.Cursor, 10) || query.Get("epoch") == "" {
				t.Fatal("delta did not bind committed position")
			}
			if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
				t.Fatal("real network delta did not revoke user", err)
			}
			current, err := recipient.Position(t.Context())
			must(t, err)
			f.allowed.Store(false)
			if err := s.Sync(t.Context()); !errors.Is(err, revocation.ErrUnavailable) {
				t.Fatal("policy failure retained authority", err)
			}
			_ = nextSyncQuery(t, queries)
			failed, err := recipient.Position(t.Context())
			must(t, err)
			if !failed.FullRequired || failed.Cursor != current.Cursor {
				t.Fatal("failed sync committed or lost Full requirement")
			}
			if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrUnavailable) {
				t.Fatal("failed source still admitted a user", err)
			}
			f.allowed.Store(true)
			must(t, s.Sync(t.Context()))
			query = nextSyncQuery(t, queries)
			if query.Has("cursor") || query.Has("epoch") {
				t.Fatal("recovery silently used delta")
			}
			must(t, s.Sync(t.Context()))
			query = nextSyncQuery(t, queries)
			if query.Get("cursor") != strconv.FormatUint(current.Cursor, 10) {
				t.Fatal("heartbeat changed synchronization position")
			}
			must(t, s.Shutdown(t.Context()))
			must(t, recipient.Close())
			reopened, err := revocation.OpenSQLite(t.Context(), storage)
			must(t, err)
			t.Cleanup(func() { must(t, reopened.Close()) })
			c.Store = reopened
			second := endpointSynchronizer(t, c)
			must(t, second.Sync(t.Context()))
			query = nextSyncQuery(t, queries)
			if query.Has("cursor") {
				t.Fatal("persisted cursor bypassed Full after reopen")
			}
			if _, err := reopened.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
				t.Fatal("restart lost committed user revoke", err)
			}
			if f.f.replay.count() != 0 || f.f.calls.Load() != 0 {
				t.Fatal("synchronization reached business replay/dispatch")
			}
		})
	}
}

func TestRevocationSynchronizerRunRealEndpoint(t *testing.T) {
	f := newRevocationFixture(t, nil)
	address, _, _ := f.server(t, false)
	recipient, _ := syncRecipient(t, [32]byte{1})
	c := syncEndpointConfig(f, address, recipient)
	c.Interval = 300 * time.Millisecond
	c.Timeout = 250 * time.Millisecond
	s := endpointSynchronizer(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("Run did not stop")
		}
	})
	awaitSyncCondition(t, func() bool { _, err := recipient.CheckUser(t.Context(), syncIdentity()); return err == nil })
	f.revoke(t, "sid", revocationIssuer, "session-1", "")
	awaitSyncCondition(t, func() bool {
		_, err := recipient.CheckUser(t.Context(), syncIdentity())
		return errors.Is(err, revocation.ErrRevoked)
	})
	f.allowed.Store(false)
	awaitSyncCondition(t, func() bool {
		position, err := recipient.Position(t.Context())
		return err == nil && position.FullRequired
	})
	f.allowed.Store(true)
	awaitSyncCondition(t, func() bool {
		_, err := recipient.CheckUser(t.Context(), syncIdentity())
		return errors.Is(err, revocation.ErrRevoked)
	})
}

func TestRevocationSynchronizerCancelKeepsSeparateSourceAndRecipientOwners(t *testing.T) {
	f := newRevocationFixture(t, nil)
	f.config.Revocations.MaxActive = 1
	var block atomic.Bool
	var once sync.Once
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	prior := f.config.Revocations.Authorize
	f.config.Revocations.Authorize = func(ctx context.Context, p Peer, g controlstate.GrantRecord) (time.Time, error) {
		if block.Load() {
			once.Do(func() { close(entered) })
			<-release
		}
		return prior(ctx, p, g)
	}
	address, _, server := f.server(t, false)
	recipient, _ := syncRecipient(t, [32]byte{1})
	c := syncEndpointConfig(f, address, recipient)
	c.Timeout = 300 * time.Millisecond
	s := endpointSynchronizer(t, c)
	must(t, s.Sync(t.Context()))
	endpoint := server.Handler.(*ingressHandler).next.(*handler).revocations
	awaitSyncCondition(t, func() bool { return len(endpoint.slots) == 0 })
	block.Store(true)
	done := make(chan error, 1)
	go func() { done <- s.Sync(t.Context()) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("source policy was not entered")
	}
	select {
	case err := <-done:
		if !errors.Is(err, revocation.ErrUnavailable) {
			t.Fatal("deadline admitted late source response", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SDK failed to cancel native I/O")
	}
	if _, err := recipient.CheckUser(t.Context(), syncIdentity()); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("SDK timeout retained user freshness", err)
	}
	if err := recipient.Close(); !errors.Is(err, revocation.ErrInUse) {
		t.Fatal("recipient lost synchronizer owner", err)
	}
	must(t, s.Shutdown(t.Context()))
	must(t, recipient.Close()) // client-side cleanup is complete
	if len(endpoint.slots) != 1 {
		t.Fatal("client cleanup released server callback slot")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := ShutdownServer(ctx, server); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("server did not retain actual source owner", err)
	}
	_, err := f.store.Revision(t.Context())
	must(t, err)
	release <- struct{}{}
	retry, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	must(t, ShutdownServer(retry, server))
	if len(endpoint.slots) != 0 {
		t.Fatal("source owner did not finish cleanup")
	}
}

func TestRevocationSynchronizerProvisionedEpochCannotFollowServer(t *testing.T) {
	f := newRevocationFixture(t, nil)
	address, _, _ := f.server(t, false)
	recipient, _ := syncRecipient(t, [32]byte{2})
	s := endpointSynchronizer(t, syncEndpointConfig(f, address, recipient))
	if err := s.Sync(t.Context()); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("server epoch automatically replaced provisioned epoch", err)
	}
	position, err := recipient.Position(t.Context())
	must(t, err)
	if position.Epoch != [32]byte{2} || position.Cursor != 0 || !position.FullRequired {
		t.Fatal("epoch failure mutated local authority")
	}
}

func TestRevocationSynchronizerGrantRevocationAndExplicitRotation(t *testing.T) {
	f := newRevocationFixture(t, nil)
	address, _, _ := f.server(t, false)
	recipient, _ := syncRecipient(t, [32]byte{1})
	c := syncEndpointConfig(f, address, recipient)
	s := endpointSynchronizer(t, c)
	must(t, s.Sync(t.Context()))
	change := stateChange(t, f.store)
	_, err := f.store.Revoke(t.Context(), controlstate.Command{OperationID: change.OperationID, Actor: change.Actor, ExpectedRevision: change.ExpectedRevision, Reason: change.Reason, Target: controlstate.Target{Kind: "grant_id", ServiceID: callerID, Value: f.grant.GrantID}})
	must(t, err)
	if err := s.Sync(t.Context()); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("revoked grant still fetched authority", err)
	}
	must(t, s.Shutdown(t.Context()))
	issued, err := f.store.IssueGrant(t.Context(), stateChange(t, f.store), f.grant.GrantBinding)
	must(t, err)
	c.GrantID = issued.Record.GrantID
	c.CredentialExpiresAt = issued.Record.ExpiresAt
	replacement := endpointSynchronizer(t, c)
	must(t, replacement.Sync(t.Context()))
	_, err = recipient.CheckUser(t.Context(), syncIdentity())
	must(t, err)
}

func TestRevocationSynchronizerRejectsSourceCursorRollback(t *testing.T) {
	f := newRevocationFixture(t, nil)
	address, _, _ := f.server(t, false)
	recipient, storage := syncRecipient(t, [32]byte{1})
	observed := time.Now().UTC().Truncate(time.Second)
	ahead := revocation.Update{Epoch: storage.Epoch, Full: true, Cursor: 1000, ObservedAt: observed, ValidUntil: observed.Add(30 * time.Second), Entries: []revocation.Entry{{Kind: "sid", Issuer: revocationIssuer, Value: "session-1", ExpiresAt: observed.Add(time.Hour)}}}
	must(t, recipient.Apply(t.Context(), ahead)) // independently provisioned prior recipient state
	s := endpointSynchronizer(t, syncEndpointConfig(f, address, recipient))
	if err := s.Sync(t.Context()); !errors.Is(err, revocation.ErrUnavailable) {
		t.Fatal("older authoritative source reset committed cursor", err)
	}
	position, err := recipient.Position(t.Context())
	must(t, err)
	if position.Cursor != 1000 || !position.FullRequired {
		t.Fatal("rollback failure changed persisted position")
	}
	must(t, s.Shutdown(t.Context()))
	// A later separately trusted recovery Full at the retained cursor must still
	// carry forward known live entries, even if its own entries omit the revoke.
	ahead.ObservedAt = time.Now().UTC().Truncate(time.Second)
	ahead.ValidUntil = ahead.ObservedAt.Add(30 * time.Second)
	ahead.Entries = nil
	must(t, recipient.Apply(t.Context(), ahead))
	if _, err := recipient.CheckUser(t.Context(), syncIdentity()); !errors.Is(err, revocation.ErrRevoked) {
		t.Fatal("failed network Full discarded known live revoke", err)
	}
}
