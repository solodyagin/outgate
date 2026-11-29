package deployment

import (
	"errors"
	"testing"

	configuration "github.com/solodyagin/outgate/internal/config"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/resourcebudget"
	"github.com/solodyagin/outgate/internal/servicecall"
)

func TestStreamResourceMapping(t *testing.T) {
	_, v := fixture(t)
	resources := obj(obj(v, "security"), "resource_limits")
	resources["streams"], resources["streams_per_session"] = 3, 2
	doc := document(t, v)
	bound, err := BindStreamResources(doc, gateway.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if bound.Service.Streams.Limits() != (resourcebudget.StreamLimits{Total: 3, PerSession: 2}) {
		t.Fatal(bound.Service.Streams.Limits())
	}
	for _, base := range []gateway.Config{bound, {Service: servicecall.Config{Streams: &resourcebudget.StreamBudget{}}}} {
		if _, err := BindStreamResources(doc, base); !errors.Is(err, ErrProfile) {
			t.Fatal("override", err)
		}
	}
	for _, empty := range []*configuration.Document{nil, {}} {
		if _, err := BindStreamResources(empty, gateway.Config{}); !errors.Is(err, ErrProfile) {
			t.Fatal("empty document", err)
		}
	}
	delete(resources, "streams")
	delete(resources, "streams_per_session")
	defaults, err := BindStreamResources(document(t, v), gateway.Config{})
	if err != nil || defaults.Service.Streams.Limits() != (resourcebudget.StreamLimits{Total: 1000, PerSession: 10}) {
		t.Fatal("schema defaults", err)
	}
	resources["streams"], resources["streams_per_session"] = 1, 2147483647
	bound, err = BindStreamResources(document(t, v), gateway.Config{})
	if err != nil || bound.Service.Streams.Limits() != (resourcebudget.StreamLimits{Total: 1, PerSession: 2147483647}) {
		t.Fatal("independent ceilings", err)
	}
}
