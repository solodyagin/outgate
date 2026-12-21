package registry

import (
	"bytes"
	"errors"
	"testing"
)

func TestDurableActivationRequiresRealReadinessAndCommit(t *testing.T) {
	r := model(t, Config{Services: map[string]ServiceConfig{"svc": serviceConfig("/api")}})
	reg := registration("svc", "one", "v1", "/api")
	result := r.connect(reg, QUIC)
	_, err := r.BindTransport(result.Session, reg, QUIC)
	ok(t, err)
	called := false
	persist := func([]byte, uint64) error { called = true; return nil }
	wantError(t, r.CommitActivationAuthorized("svc", "/api", persist), ErrConflict)
	if called {
		t.Fatal("unready activation reached storage")
	}
	ok(t, r.SetReady(result.Session, true))
	before, err := r.MarshalSnapshot()
	ok(t, err)
	sentinel := errors.New("uncertain commit")
	var stored []byte
	err = r.CommitActivationAuthorized("svc", "/api", func(data []byte, previous uint64) error {
		if previous != r.revision || r.state("svc", "/api") != Pending {
			t.Fatal("activation published before durable commit")
		}
		stored = bytes.Clone(data)
		return sentinel
	})
	wantError(t, err, sentinel)
	wantError(t, r.CanDispatch(result.Session), ErrPublicationUnavailable)
	// Reconcile both outcomes without manufacturing ready state.
	ok(t, r.ReconcileRegistrationAuthorized(before))
	ok(t, r.SetReady(result.Session, true))
	ok(t, r.CommitActivationAuthorized("svc", "/api", func(data []byte, _ uint64) error { stored = bytes.Clone(data); return nil }))
	actual, err := r.MarshalSnapshot()
	ok(t, err)
	if !bytes.Equal(actual, stored) {
		t.Fatal("published snapshot differs")
	}
	r.selected("/api/x", "", result.Session)
	called = false
	ok(t, r.CommitActivationAuthorized("svc", "/api", persist))
	if called {
		t.Fatal("already activated route caused another durable mutation")
	}
}

func TestActivationLostCommitResultResyncsCommittedCandidate(t *testing.T) {
	r := model(t, Config{Services: map[string]ServiceConfig{"svc": serviceConfig("/api")}})
	reg := registration("svc", "one", "v1", "/api")
	registered := r.connect(reg, QUIC)
	_, err := r.BindTransport(registered.Session, reg, QUIC)
	ok(t, err)
	ok(t, r.SetReady(registered.Session, true))
	var durable []byte
	uncertain := errors.New("lost activation commit receipt")
	wantError(t, r.CommitActivationAuthorized("svc", "/api", func(data []byte, _ uint64) error {
		durable = bytes.Clone(data)
		return uncertain
	}), uncertain)
	wantError(t, r.CanDispatch(registered.Session), ErrPublicationUnavailable)
	ok(t, r.ReconcileRegistrationAuthorized(durable))
	ok(t, r.SetReady(registered.Session, true))
	r.selected("/api/x", "", registered.Session)
}
