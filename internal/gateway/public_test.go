package gateway

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/publichttp"
	"github.com/solodyagin/outgate/internal/registry"
)

func TestPublicResolverChecksCurrentInternalOnlyAndExactSession(t *testing.T) {
	config := sqliteConfig(t)
	route := recipientRoute(t, config)
	store, err := controlstate.Open(t.Context(), config.Tunnel.Control)
	check(t, err)
	t.Cleanup(func() { _ = store.Close() })
	var lookedUp int
	next := recipientTransport{route.Session}
	resolve := publicResolver(store, func(session *registry.Session) (publicTransport, error) {
		lookedUp++
		if session != route.Session {
			t.Fatal("resolver changed the selected session")
		}
		return next, nil
	})
	update := func(snapshot controlstate.AccessSnapshot) {
		t.Helper()
		id, err := uuid.NewV7()
		check(t, err)
		revision, err := store.Revision(t.Context())
		check(t, err)
		_, err = store.ReplaceAccess(t.Context(), controlstate.Change{OperationID: id.String(), Actor: "operator", ExpectedRevision: revision, Reason: "public resolver test"}, snapshot)
		check(t, err)
	}
	blocked := controlstate.AccessSnapshot{InternalOnly: []controlstate.InternalOnly{
		{Target: route.ServiceID, Paths: []string{"/api/private"}, Methods: []string{"GET"}, Callers: []string{"api"}},
	}}
	update(blocked)
	if _, err = resolve(t.Context(), route, "GET", "/api/%70rivate/items"); !errors.Is(err, publichttp.ErrForbidden) || lookedUp != 0 {
		t.Fatal("internal-only rule did not stop session resolution", err)
	}
	if _, err = resolve(t.Context(), route, "HEAD", "/api/private"); !errors.Is(err, publichttp.ErrForbidden) || lookedUp != 0 {
		t.Fatal("HEAD bypassed an internal-only GET route", err)
	}
	if transport, err := resolve(t.Context(), route, "POST", "/api/private"); err != nil || transport != next {
		t.Fatal("internal-only rule affected a different method", err)
	}
	if transport, err := resolve(t.Context(), route, "GET", "/api/privateer"); err != nil || transport != next {
		t.Fatal("internal-only rule crossed a path segment boundary", err)
	}
	update(controlstate.AccessSnapshot{})
	if transport, err := resolve(t.Context(), route, "GET", "/api/private"); err != nil || transport != next {
		t.Fatal("request did not pick up the current durable policy", err)
	}
	wrong := publicResolver(store, func(*registry.Session) (publicTransport, error) { return recipientTransport{}, nil })
	if _, err = wrong(t.Context(), route, "GET", "/api/private"); !errors.Is(err, ErrClosed) {
		t.Fatal("resolver accepted a different session", err)
	}
	changing := publicResolver(store, func(*registry.Session) (publicTransport, error) {
		update(blocked)
		return next, nil
	})
	if _, err = changing(t.Context(), route, "GET", "/api/private"); !errors.Is(err, ErrClosed) {
		t.Fatal("resolver ignored a policy update during selection", err)
	}
}
