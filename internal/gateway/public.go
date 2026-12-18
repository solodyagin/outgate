package gateway

import (
	"context"
	"errors"
	"net/http"

	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/publichttp"
	"github.com/solodyagin/outgate/internal/registry"
)

// NewPublicFrontend binds the public listener to the owned registry, policy
// store and exact sessions. Stop and join the frontend before shared shutdown.
func (r *Runtime) NewPublicFrontend(c publichttp.Config) (*http.Server, error) {
	if r == nil || r.routes == nil || c.Routes != nil || c.Ready != nil || c.Resolve != nil {
		return nil, publichttp.ErrConfig
	}
	c.Routes, c.Ready = r.routes, r.Ready
	if c.Browser != nil {
		c.Resolve = r.publicResolve
	}
	return publichttp.NewServer(c)
}

type publicTransport interface {
	http.RoundTripper
	Handle() *registry.Session
}

func publicResolver(store *controlstate.Store, resolve func(*registry.Session) (publicTransport, error)) func(context.Context, registry.Decision, string, string) (http.RoundTripper, error) {
	return func(ctx context.Context, route registry.Decision, method, uri string) (http.RoundTripper, error) {
		revision, err := store.AuthorizePublicAccess(ctx, route.ServiceID, method, uri)
		if errors.Is(err, controlstate.ErrDenied) {
			return nil, publichttp.ErrForbidden
		}
		if err != nil {
			return nil, err
		}
		transport, err := resolve(route.Session)
		if err != nil {
			return nil, err
		}
		if transport == nil || transport.Handle() != route.Session {
			return nil, ErrClosed
		}
		current, err := store.Revision(ctx)
		if err != nil || current != revision || ctx.Err() != nil {
			return nil, ErrClosed
		}
		return transport, nil
	}
}
