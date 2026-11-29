package deployment

import (
	"errors"
	"testing"

	configuration "github.com/solodyagin/outgate/internal/config"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/resourcebudget"
	"github.com/solodyagin/outgate/internal/servicecall"
)

func TestRequestResourceMapping(t *testing.T) {
	_, v := fixture(t)
	obj(obj(v, "security"), "resource_limits")["concurrency_per_target"] = 2
	doc := document(t, v)
	base := gateway.Config{MaxRequests: 3}
	bound, err := BindRequestResources(doc, base)
	if err != nil {
		t.Fatal(err)
	}
	if bound.Service.Requests.Limits() != (resourcebudget.RequestLimits{Total: 3, PerTarget: 2}) {
		t.Fatal("mapping", bound.Service.Requests.Limits())
	}
	if bound.MaxRequests != 3 {
		t.Fatal("runtime reservation changed")
	}
	for _, base := range []gateway.Config{{}, {MaxRequests: -1}, {MaxRequests: 1000001}, bound, {MaxRequests: 3, Service: servicecall.Config{Requests: &resourcebudget.RequestBudget{}}}} {
		if _, err := BindRequestResources(doc, base); !errors.Is(err, ErrProfile) {
			t.Fatal("missing capacity/override", err)
		}
	}
	if _, err := BindRequestResources(&configuration.Document{}, gateway.Config{MaxRequests: 3}); !errors.Is(err, ErrProfile) {
		t.Fatal("zero document", err)
	}
	obj(obj(v, "security"), "resource_limits")["concurrency_per_target"] = 2147483647
	maximum, err := BindRequestResources(document(t, v), gateway.Config{MaxRequests: 1})
	if err != nil || maximum.Service.Requests.Limits().PerTarget != 2147483647 {
		t.Fatal("larger per-target ceiling rejected", err)
	}
}
