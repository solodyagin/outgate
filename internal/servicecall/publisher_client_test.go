package servicecall

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
)

func sdkPublisherConfig(f *revocationFixture, address string) revocation.PublisherConfig {
	return revocation.PublisherConfig{Endpoint: address + sessionRevocationPath, ServiceID: callerID, TrustDomain: f.config.TrustDomain, Epoch: [32]byte{1}, GrantID: f.grant.GrantID, Certificate: f.f.clientTLS.Certificates[0], ServerRoots: f.f.clientTLS.RootCAs, CredentialExpiresAt: f.grant.ExpiresAt, MaxActive: 4}
}
func sdkPublisher(t *testing.T, f *revocationFixture, address string) *revocation.Publisher {
	t.Helper()
	p, err := revocation.NewPublisher(t.Context(), sdkPublisherConfig(f, address))
	must(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		must(t, p.Shutdown(ctx))
	})
	return p
}
func sdkPublicationError(t *testing.T, err error, status int, code string) {
	t.Helper()
	var safe *revocation.PublicationError
	if !errors.As(err, &safe) || safe.StatusCode() != status || safe.Code() != code {
		t.Fatal("wrong publisher safe rejection", err)
	}
}

func TestSDKPublisherThroughActualPOSTAndSynchronizer(t *testing.T) {
	for _, kind := range []string{"sid", "jti", "issuer_key"} {
		t.Run(kind, func(t *testing.T) {
			f := newPublicationFixture(t)
			address, client, _ := f.server(t, true)
			publisher := sdkPublisher(t, f, address)
			recipient, _ := syncRecipient(t, [32]byte{1})
			syncer := endpointSynchronizer(t, syncEndpointConfig(f, address, recipient))
			must(t, syncer.Sync(t.Context()))
			identity := syncIdentity()
			_, err := recipient.CheckUser(t.Context(), identity)
			must(t, err)
			current, _ := decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
			doc := publicationDocument(t, f)
			doc.ExpectedRevision = current.Cursor
			doc.Kind = kind
			switch kind {
			case "sid":
				doc.Value = identity.SessionID
			case "jti":
				doc.Value = identity.TokenID
				doc.RecipientService = callerID
			case "issuer_key":
				doc.Value = identity.KeyID
			}
			key := publicationKey(t)
			receipt, err := publisher.Publish(t.Context(), key, doc)
			must(t, err)
			if receipt.OperationID != key || receipt.Epoch != doc.Epoch || receipt.Revision != current.Cursor+1 {
				t.Fatal("SDK receipt binding")
			}
			_, err = recipient.CheckUser(t.Context(), identity)
			must(t, err)
			must(t, syncer.Sync(t.Context()))
			if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
				t.Fatal("SDK publication not synchronized", err)
			}
			again, err := publisher.Publish(t.Context(), key, doc)
			must(t, err)
			if again != receipt {
				t.Fatal("SDK retry changed original receipt")
			}
			_, err = publisher.Publish(t.Context(), publicationKey(t), doc)
			sdkPublicationError(t, err, 409, "revision_conflict")
			// Refresh only after a proven failed CAS; explicitly create a new command.
			current, _ = decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
			fresh := doc
			fresh.ExpectedRevision = current.Cursor
			fresh.Value = "another-revoked-id"
			_, err = publisher.Publish(t.Context(), publicationKey(t), fresh)
			must(t, err)
			// Same committed key with changed payload cannot recover somebody else's result.
			_, err = publisher.Publish(t.Context(), key, fresh)
			sdkPublicationError(t, err, 409, "operation_conflict")
			f.allowed.Store(false)
			_, err = publisher.Publish(t.Context(), key, doc)
			sdkPublicationError(t, err, 403, "forbidden")
			if f.f.replay.count() != 0 || f.f.calls.Load() != 0 {
				t.Fatal("SDK publisher reached business replay/dispatch")
			}
		})
	}
}

type lostPublisherReceipt struct {
	http.ResponseWriter
	drop    *atomic.Bool
	dropped bool
}

func (w *lostPublisherReceipt) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *lostPublisherReceipt) WriteHeader(status int) {
	if status == 200 && w.drop.CompareAndSwap(false, true) {
		conn, _, err := http.NewResponseController(w.ResponseWriter).Hijack()
		if err == nil {
			w.dropped = true
			_ = conn.Close()
			return
		}
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *lostPublisherReceipt) Write(data []byte) (int, error) {
	if w.dropped {
		return 0, io.ErrClosedPipe
	}
	return w.ResponseWriter.Write(data)
}

func TestSDKPublisherLostCommittedReceiptRequiresExactManualRetry(t *testing.T) {
	f := newPublicationFixture(t)
	var dropped atomic.Bool
	var posts atomic.Int32
	f.wrap = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == sessionRevocationPath {
				posts.Add(1)
				next.ServeHTTP(&lostPublisherReceipt{ResponseWriter: w, drop: &dropped}, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	address, client, _ := f.server(t, false)
	p := sdkPublisher(t, f, address)
	doc := publicationDocument(t, f)
	key := publicationKey(t)
	receipt, err := p.Publish(t.Context(), key, doc)
	if !errors.Is(err, revocation.ErrPublicationUncertain) || receipt != (v1.SessionRevocationReceipt{}) || posts.Load() != 1 || !dropped.Load() {
		t.Fatal("lost committed receipt retried or guessed success", err, posts.Load())
	}
	revision, err := f.store.Revision(t.Context())
	must(t, err)
	if revision != uint64(doc.ExpectedRevision)+1 {
		t.Fatal("fault was not after actual durable commit")
	}
	// The complete saved command is explicitly resubmitted under current authority.
	receipt, err = p.Publish(t.Context(), key, doc)
	must(t, err)
	if receipt.Revision != v1.U64(revision) || posts.Load() != 2 {
		t.Fatal("manual retry did not recover original durable receipt")
	}
	snapshot, _ := decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
	if snapshot.Cursor != receipt.Revision || len(snapshot.Entries) != 1 {
		t.Fatal("manual retry added a mutation")
	}
	events, err := f.store.Events(t.Context(), 0, 10)
	must(t, err)
	if len(events) != 2 {
		t.Fatal("ambiguous retry duplicated audit")
	}
}

func TestSDKPublisherExactRetryAfterItemExpiryAndCredentialRotation(t *testing.T) {
	f := newPublicationFixture(t)
	expiry := time.Now().UTC().Truncate(time.Second).Add(3 * time.Second)
	prior := f.config.SessionRevocations.Authorize
	f.config.SessionRevocations.Authorize = func(ctx context.Context, p Peer, g controlstate.GrantRecord, item controlstate.UserRevocation) (controlstate.PublisherPolicy, error) {
		policy, err := prior(ctx, p, g, item)
		// Trusted profile for this deliberately short-lived test session. Its deadline
		// is fixed independently of request input; no live long-duration identity uses it.
		policy.RetainUntil = expiry
		return policy, err
	}
	address, client, _ := f.server(t, true)
	p := sdkPublisher(t, f, address)
	doc := publicationDocument(t, f)
	doc.Value = "short-lived-session"
	doc.ExpiresAt = v1.U64(expiry.Unix())
	key := publicationKey(t)
	first, err := p.Publish(t.Context(), key, doc)
	must(t, err)
	time.Sleep(time.Until(expiry.Add(time.Millisecond)))
	again, err := p.Publish(t.Context(), key, doc)
	must(t, err)
	if again != first {
		t.Fatal("SDK rejected exact retry after item expiry")
	}
	current, _ := decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
	expired := doc
	expired.ExpectedRevision = current.Cursor
	_, err = p.Publish(t.Context(), publicationKey(t), expired)
	sdkPublicationError(t, err, 400, "invalid_request")
	binding := f.grant.GrantBinding
	_, err = f.store.Revoke(t.Context(), controlstate.Command{OperationID: publicationKey(t), Actor: "security-operator", Reason: "rotate publisher credential", ExpectedRevision: uint64(current.Cursor), Target: controlstate.Target{Kind: "grant_id", ServiceID: callerID, Value: f.grant.GrantID}})
	must(t, err)
	_, err = p.Publish(t.Context(), key, doc)
	sdkPublicationError(t, err, 403, "forbidden")
	must(t, p.Shutdown(t.Context()))
	issued, err := f.store.IssueGrant(t.Context(), stateChange(t, f.store), binding)
	must(t, err)
	f.grant = issued.Record
	rotated := sdkPublisher(t, f, address)
	again, err = rotated.Publish(t.Context(), key, doc)
	must(t, err)
	if again != first {
		t.Fatal("SDK credential rotation changed stable operation identity")
	}
}
