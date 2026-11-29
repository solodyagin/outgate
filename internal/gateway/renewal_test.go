package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/servicecall"
)

type renewalReplay struct{ ready func(context.Context) error }

func (s renewalReplay) Ready(ctx context.Context) error { return s.ready(ctx) }
func (renewalReplay) Reserve(context.Context, httpsig.Reservation) error {
	panic("renewal must not reserve replay")
}

func TestRenewalDependenciesRemainFreshAndFailClosed(t *testing.T) {
	for _, failure := range []string{"none", "replay", "policy", "health", "unbounded-health", "canceled"} {
		t.Run(failure, func(t *testing.T) {
			pool, err := servicecall.NewSecurityRenewal(servicecall.RenewalOptions{MaxActive: 1})
			check(t, err)
			config := servicecall.Config{Renewal: pool, Replay: renewalReplay{ready: func(context.Context) error {
				if failure == "replay" {
					return ErrClosed
				}
				return nil
			}}}
			config.RenewSecurity = func(context.Context, servicecall.Call, delivery.Key, registry.Decision, servicecall.Recipient) (time.Time, error) {
				if failure == "policy" {
					return time.Time{}, ErrClosed
				}
				return time.Now().Add(time.Second), nil
			}
			freshUntil := time.Now().Add(200 * time.Millisecond)
			bound := withRenewalHealth(config, func(context.Context) (time.Time, error) {
				if failure == "health" {
					return time.Time{}, ErrClosed
				}
				if failure == "unbounded-health" {
					return time.Now().Add(6 * time.Second), nil
				}
				return freshUntil, nil
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if failure == "canceled" {
				cancel()
			}
			until, err := bound.RenewSecurity(ctx, servicecall.Call{}, delivery.Key{}, registry.Decision{}, servicecall.Recipient{})
			if failure == "none" {
				check(t, err)
				if !until.Equal(freshUntil) {
					t.Fatal("dependency deadline not applied", until)
				}
			} else if err == nil {
				t.Fatal("dependency failure admitted", failure)
			}
		})
	}
}

func TestSQLiteRenewalCompositionIsExplicit(t *testing.T) {
	config := sqliteConfig(t)
	var err error
	config.Service.Renewal, err = servicecall.NewSecurityRenewal(servicecall.RenewalOptions{MaxActive: config.MaxRequests})
	check(t, err)
	runtime, err := OpenSQLiteRuntime(t.Context(), config)
	check(t, err)
	if runtime.Ready(t.Context()) == nil {
		t.Fatal("renewal bypassed replay barrier")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	check(t, runtime.Shutdown(ctx))
	config.Service.RenewSecurity = func(context.Context, servicecall.Call, delivery.Key, registry.Decision, servicecall.Recipient) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}
	if _, err := OpenSQLiteRuntime(t.Context(), config); !errors.Is(err, servicecall.ErrConfig) {
		t.Fatal("custom authority override", err)
	}
}
