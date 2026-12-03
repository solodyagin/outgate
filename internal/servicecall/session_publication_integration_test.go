package servicecall

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
)

// CAS is read through the publisher's independently authorized own-scope GET;
// source mutation in this test happens exclusively through the real mTLS POST.
func TestSessionPublicationThroughSynchronizerAndDurableRecipient(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, kind := range []string{"sid", "jti", "issuer_key"} {
			t.Run(fmt.Sprintf("h2=%v/%s", h2, kind), func(t *testing.T) {
				f := newPublicationFixture(t)
				address, client, _ := f.server(t, h2)
				recipient, storage := syncRecipient(t, [32]byte{1})
				syncer := endpointSynchronizer(t, syncEndpointConfig(f, address, recipient))
				must(t, syncer.Sync(t.Context()))
				identity := syncIdentity()
				_, err := recipient.CheckUser(t.Context(), identity)
				must(t, err)
				cursor, _ := decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
				doc := publicationDocument(t, f)
				doc.ExpectedRevision = cursor.Cursor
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
				receipt := publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 200, "")
				if receipt.Revision != cursor.Cursor+1 || receipt.Epoch != doc.Epoch || receipt.OperationID != key {
					t.Fatal("wrong durable operation binding")
				}
				// The recipient only changes after real synchronization, not from the receipt.
				_, err = recipient.CheckUser(t.Context(), identity)
				must(t, err)
				must(t, syncer.Sync(t.Context()))
				if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
					t.Fatal("network publication did not revoke user", err)
				}
				position, err := recipient.Position(t.Context())
				must(t, err)
				if position.Cursor != uint64(receipt.Revision) {
					t.Fatal("GET did not expose committed operation boundary")
				}
				unrelated := identity
				switch kind {
				case "sid":
					unrelated.SessionID = "other-session"
				case "jti":
					unrelated.TokenID = "other-assertion"
				case "issuer_key":
					unrelated.KeyID = "other-key"
				}
				_, err = recipient.CheckUser(t.Context(), unrelated)
				must(t, err)
				// Exact retry neither publishes a second revision nor changes recipient state.
				again := publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 200, "")
				if again != receipt {
					t.Fatal("retry changed receipt")
				}
				must(t, syncer.Sync(t.Context()))
				after, err := recipient.Position(t.Context())
				must(t, err)
				if after.Cursor != position.Cursor {
					t.Fatal("retry advanced source cursor")
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				must(t, syncer.Shutdown(ctx))
				must(t, recipient.Close())
				reopened, err := revocation.OpenSQLite(t.Context(), storage)
				must(t, err)
				defer reopened.Close()
				// Recovery may require a new Full; establish it through the network again.
				resumed := endpointSynchronizer(t, syncEndpointConfig(f, address, reopened))
				must(t, resumed.Sync(t.Context()))
				if _, err := reopened.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
					t.Fatal("recipient restart lost publication", err)
				}
				must(t, resumed.Shutdown(ctx))
				if f.f.replay.count() != 0 || f.f.calls.Load() != 0 {
					t.Fatal("publication touched business replay/dispatch")
				}
			})
		}
	}
}

func TestSessionPublicationReadWritePoliciesAreIndependent(t *testing.T) {
	f := newPublicationFixture(t)
	var writeAllowed, readAllowed atomic.Bool
	readAllowed.Store(true)
	priorWrite, priorRead := f.config.SessionRevocations.Authorize, f.config.Revocations.Authorize
	f.config.SessionRevocations.Authorize = func(ctx context.Context, p Peer, g controlstate.GrantRecord, item controlstate.UserRevocation) (controlstate.PublisherPolicy, error) {
		if !writeAllowed.Load() {
			return controlstate.PublisherPolicy{}, controlstate.ErrDenied
		}
		return priorWrite(ctx, p, g, item)
	}
	f.config.Revocations.Authorize = func(ctx context.Context, p Peer, g controlstate.GrantRecord) (time.Time, error) {
		if !readAllowed.Load() {
			return time.Time{}, controlstate.ErrDenied
		}
		return priorRead(ctx, p, g)
	}
	address, client, _ := f.server(t, true)
	// The installation also has an independent trusted revision provider. GET
	// remains separately authorized and is never bypassed by write permission.
	doc := publicationDocument(t, f)
	decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
	publicationResponse(t, client, publicationRequest(t, f, address, publicationKey(t), doc), 403, "forbidden")
	writeAllowed.Store(true)
	readAllowed.Store(false)
	decodeRevocations(t, client, f.request(t, address, "scope=user"), 403)
	key := publicationKey(t)
	receipt := publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 200, "")
	if receipt.Revision != doc.ExpectedRevision+1 {
		t.Fatal("write policy did not commit")
	}
	writeAllowed.Store(false)
	readAllowed.Store(true)
	decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
	publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 403, "forbidden")
}

func TestSessionPublicationNativeTimeoutRetainsOwnerAndSafeShutdown(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprint(h2), func(t *testing.T) {
			f := newPublicationFixture(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var released atomic.Bool
			unblock := func() {
				if released.CompareAndSwap(false, true) {
					close(release)
				}
			}
			defer unblock()
			prior := f.config.SessionRevocations.Authorize
			f.config.SessionRevocations.MaxActive = 1
			f.config.SessionRevocations.Timeout = 300 * time.Millisecond
			f.config.SessionRevocations.Authorize = func(ctx context.Context, p Peer, g controlstate.GrantRecord, item controlstate.UserRevocation) (controlstate.PublisherPolicy, error) {
				close(entered)
				<-release
				return prior(ctx, p, g, item)
			}
			address, client, server := f.server(t, h2)
			doc := publicationDocument(t, f)
			key := publicationKey(t)
			first := publicationRequest(t, f, address, key, doc)
			var firstConn net.Conn
			first = first.WithContext(httptrace.WithClientTrace(first.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { firstConn = info.Conn }}))
			done := make(chan error, 1)
			go func() {
				response, err := client.Do(first)
				if response != nil {
					_, _ = io.Copy(io.Discard, response.Body)
					response.Body.Close()
				}
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("publisher authority not entered")
			}
			publicationResponse(t, client, publicationRequest(t, f, address, publicationKey(t), doc), 429, "rate_limited")
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("native expiry failed to close blocked request")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("native expiry waited for authority")
			}
			// The sibling GET remains available, on HTTP/2 using the same client/connection.
			siblingRequest := f.request(t, address, "scope=user")
			var siblingConn net.Conn
			siblingRequest = siblingRequest.WithContext(httptrace.WithClientTrace(siblingRequest.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { siblingConn = info.Conn }}))
			_, sibling := decodeRevocations(t, client, siblingRequest, 200)
			if h2 && (sibling.ProtoMajor != 2 || siblingConn != firstConn) {
				t.Fatal("sibling was not HTTP/2")
			}
			endpoint := server.Handler.(*ingressHandler).next.(*handler).publications
			if len(endpoint.slots) != 1 {
				t.Fatal("native reset released a live publisher owner")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			err := ShutdownServer(ctx, server)
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("shutdown ignored publisher callback", err)
			}
			revision, err := f.store.Revision(t.Context())
			must(t, err)
			if revision != uint64(doc.ExpectedRevision) {
				t.Fatal("expired callback committed mutation")
			}
			unblock()
			retry, stop := context.WithTimeout(t.Context(), 2*time.Second)
			defer stop()
			must(t, ShutdownServer(retry, server))
			if len(endpoint.slots) != 0 {
				t.Fatal("completed publisher retained slot")
			}
			revision, err = f.store.Revision(t.Context())
			must(t, err)
			if revision != uint64(doc.ExpectedRevision) {
				t.Fatal("late callback revived expired command")
			}
		})
	}
}

func TestSessionPublicationGlobalAndPublisherRates(t *testing.T) {
	for _, scope := range []string{"listener", "publisher-global", "publisher"} {
		t.Run(scope, func(t *testing.T) {
			f := newPublicationFixture(t)
			switch scope {
			case "listener":
				f.config.GlobalRate = GlobalRate{PerSecond: 1, Burst: 1}
			case "publisher-global":
				f.config.SessionRevocations.GlobalRate = GlobalRate{PerSecond: 1, Burst: 1}
			case "publisher":
				f.config.SessionRevocations.Callers[callerID] = CallerLimit{PerSecond: 1, Burst: 1}
			}
			address, client, _ := f.server(t, true)
			doc := publicationDocument(t, f)
			key := publicationKey(t)
			publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 200, "")
			publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 429, "rate_limited")
			if f.checks.Load() != 1 {
				t.Fatal("rate rejection ran authority callback")
			}
		})
	}
}

func TestSessionPublicationRuntimeGateUsesBoundedSafeErrors(t *testing.T) {
	for _, status := range []int{429, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			f := newPublicationFixture(t)
			// Model the shared runtime's pre-dispatch readiness/capacity branch without
			// replacing service ingress or starting any business transport/replay owner.
			f.observe = func(r *http.Request) {
				deadline, ok := r.Context().Deadline()
				if !ok || time.Until(deadline) > 2*time.Second {
					t.Error("runtime gate lacks issuer deadline")
				}
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			must(t, err)
			f.config.AllowedAuthorities = append(f.config.AllowedAuthorities, listener.Addr().String())
			server, err := NewServer(f.config)
			must(t, err)
			server.Handler = ComposeRuntimeHandler(server.Handler, func(http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.observe(r); RejectRuntime(w, r, status) })
			})
			done := make(chan error, 1)
			go func() { done <- server.ServeTLS(listener, "", "") }()
			transport := &http.Transport{TLSClientConfig: f.f.clientTLS.Clone(), ForceAttemptHTTP2: true}
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			t.Cleanup(func() {
				transport.CloseIdleConnections()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				must(t, ShutdownServer(ctx, server))
				if err := <-done; !errors.Is(err, http.ErrServerClosed) {
					t.Error(err)
				}
			})
			code := "unavailable"
			if status == 429 {
				code = "rate_limited"
			}
			publicationResponse(t, client, publicationRequest(t, f, "https://"+listener.Addr().String(), publicationKey(t), publicationDocument(t, f)), status, code)
			if f.checks.Load() != 0 {
				t.Fatal("runtime rejection reached publisher")
			}
		})
	}
}

func TestSessionPublicationRejectsUnreadHTTP1UploadWithoutDrain(t *testing.T) {
	f := newPublicationFixture(t)
	address, _, _ := f.server(t, false)
	parsed, err := url.Parse(address)
	must(t, err)
	conn, err := tls.Dial("tcp", parsed.Host, f.f.clientTLS)
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	// Send headers only. Waiting to drain the declared upload would hang here.
	_, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 8193\r\nIdempotency-Key: %s\r\nX-Outgate-Deployment-Grant-ID: %s\r\n\r\n", sessionRevocationPath, parsed.Host, publicationKey(t), f.grant.GrantID)
	must(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	must(t, err)
	defer response.Body.Close()
	if response.StatusCode != 413 || !response.Close || f.checks.Load() != 0 {
		t.Fatal("rejection drained unread upload or ran authority")
	}
	raw, err := io.ReadAll(response.Body)
	must(t, err)
	safe, err := v1.DecodeSessionRevocationError(raw)
	must(t, err)
	if safe.Code != "body_too_large" {
		t.Fatal("unsafe upload rejection")
	}
}

func TestSessionPublicationRequiresVerifiedSPIFFEPeer(t *testing.T) {
	f := newPublicationFixture(t)
	f.config.TrustDomain = "unrelated.example"
	address, client, _ := f.server(t, true)
	publicationResponse(t, client, publicationRequest(t, f, address, publicationKey(t), publicationDocument(t, f)), 401, "unauthenticated")
	if f.checks.Load() != 0 {
		t.Fatal("unverified publisher reached authority")
	}
}

func TestSessionPublicationCommittedRetryChecksGrantAndSurvivesRotation(t *testing.T) {
	f := newPublicationFixture(t)
	address, client, _ := f.server(t, true)
	doc := publicationDocument(t, f)
	key := publicationKey(t)
	first := publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 200, "")
	binding := f.grant.GrantBinding
	_, err := f.store.Revoke(t.Context(), controlstate.Command{OperationID: publicationKey(t), Actor: "security-operator", Reason: "rotate publisher credential", ExpectedRevision: uint64(first.Revision), Target: controlstate.Target{Kind: "grant_id", ServiceID: callerID, Value: f.grant.GrantID}})
	must(t, err)
	publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 403, "forbidden")
	decodeRevocations(t, client, f.request(t, address, "scope=user"), 403)
	issued, err := f.store.IssueGrant(t.Context(), stateChange(t, f.store), binding)
	must(t, err)
	f.grant = issued.Record
	// Fresh authentication for the same stable service actor can recover the
	// original receipt; current CAS no longer matches the original payload.
	again := publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 200, "")
	if again != first {
		t.Fatal("credential rotation changed operation identity")
	}
	snapshot, _ := decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
	if snapshot.Cursor <= first.Revision || len(snapshot.Entries) != 1 {
		t.Fatal("rotation lost committed revocation")
	}
}
