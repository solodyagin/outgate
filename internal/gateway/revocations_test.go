package gateway

import (
	"errors"
	"testing"

	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/servicecall"
)

func TestRevocationEndpointUsesOnlyOwnedControlStore(t *testing.T) {
	store := &controlstate.Store{}
	original := servicecall.Config{Revocations: &servicecall.RevocationConfig{MaxActive: 4}}
	bound, err := bindRevocationStore(original, store)
	if err != nil || bound.Revocations.Store != store || original.Revocations.Store != nil || bound.Revocations == original.Revocations {
		t.Fatal("source binding changed caller configuration or borrowed the wrong store")
	}
	for _, candidate := range []servicecall.Config{bound, {Revocations: &servicecall.RevocationConfig{Store: &controlstate.Store{}}}} {
		if _, err := bindRevocationStore(candidate, store); !errors.Is(err, servicecall.ErrConfig) {
			t.Fatal("explicit foreign/prebound store accepted", err)
		}
	}
	if _, err := bindRevocationStore(original, nil); !errors.Is(err, servicecall.ErrConfig) {
		t.Fatal("nil owned store accepted", err)
	}
	if unchanged, err := bindRevocationStore(servicecall.Config{}, store); err != nil || unchanged.Revocations != nil {
		t.Fatal("endpoint implicitly enabled")
	}
}
