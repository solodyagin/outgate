package servicecall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
)

const revocationIssuer = "https://issuer.example"

type revocationFixture struct {
	f       *fixture
	store   *controlstate.Store
	grant   controlstate.GrantRecord
	config  Config
	checks  atomic.Int32
	allowed atomic.Bool
	observe func(*http.Request)
	wrap    func(http.Handler) http.Handler
}

func newRevocationFixture(t *testing.T, modify func(*controlstate.Config)) *revocationFixture {
	t.Helper()
	f := &revocationFixture{f: testFixture(t)}
	c := controlstate.Config{Path: filepath.Join(t.TempDir(), "control.db"), Epoch: [32]byte{1}, Services: map[string][]string{callerID: {"/sender"}, targetID: {"/api"}}, UserRevocations: &controlstate.UserRevocationConfig{Capacity: 128, MaxBatch: 128, Principals: map[string][]string{"publisher": {revocationIssuer, "https://other.example"}}, Recipients: map[string][]string{callerID: {revocationIssuer}, targetID: {"https://other.example"}}}}
	if modify != nil {
		modify(&c)
	}
	must(t, controlstate.Initialize(t.Context(), c))
	var err error
	f.store, err = controlstate.Open(t.Context(), c)
	must(t, err)
	t.Cleanup(func() { must(t, f.store.Close()) })
	spki := sha256.Sum256(f.f.clientTLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	issued, err := f.store.IssueGrant(t.Context(), stateChange(t, f.store), controlstate.GrantBinding{ServiceID: callerID, InstanceID: "sender-1", Version: "v1", Paths: []string{"/sender"}, Mounts: map[string]string{}, PathMode: "preserve", SPKI: hex.EncodeToString(spki[:]), ArtifactDigest: "sha256:" + strings.Repeat("a", 64), ExpiresAt: time.Now().Add(20 * time.Minute)})
	must(t, err)
	f.grant = issued.Record
	f.allowed.Store(true)
	f.config = f.f.config
	f.config.Revocations = &RevocationConfig{Store: f.store, MaxActive: 4, GlobalRate: GlobalRate{PerSecond: 1000, Burst: 1000}, Callers: map[string]CallerLimit{callerID: {PerSecond: 1000, Burst: 1000}}, Authorize: func(ctx context.Context, peer Peer, grant controlstate.GrantRecord) (time.Time, error) {
		f.checks.Add(1)
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		if !f.allowed.Load() || peer.ServiceID != callerID || grant.ServiceID != callerID {
			return time.Time{}, controlstate.ErrDenied
		}
		return time.Now().Add(time.Second), nil
	}}
	return f
}
func (f *revocationFixture) revoke(t *testing.T, kind, issuer, value, recipient string) {
	t.Helper()
	c := stateChange(t, f.store)
	c.Actor = "publisher"
	_, err := f.store.RevokeUser(t.Context(), c, controlstate.UserRevocation{Kind: kind, Issuer: issuer, Value: value, RecipientService: recipient, ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour)})
	must(t, err)
}
func (f *revocationFixture) server(t *testing.T, h2 bool) (string, *http.Client, *http.Server) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	f.config.AllowedAuthorities = append(f.config.AllowedAuthorities, listener.Addr().String())
	server, err := NewServer(f.config)
	must(t, err)
	if observer := f.observe; observer != nil {
		server.Handler = ComposeRuntimeHandler(server.Handler, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { observer(r); next.ServeHTTP(w, r) })
		})
	}

	if f.wrap != nil {
		server.Handler = ComposeRuntimeHandler(server.Handler, f.wrap)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	transport := &http.Transport{TLSClientConfig: f.f.clientTLS.Clone(), DisableKeepAlives: !h2, ForceAttemptHTTP2: h2}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		must(t, ShutdownServer(ctx, server))
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return "https://" + listener.Addr().String(), &http.Client{Transport: transport, Timeout: 3 * time.Second}, server
}
func (f *revocationFixture) request(t *testing.T, address, query string) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/outgate/revocations?"+query, nil)
	must(t, err)
	r.Header.Set("X-Outgate-Deployment-Grant-ID", f.grant.GrantID)
	return r
}
func decodeRevocations(t *testing.T, client *http.Client, req *http.Request, status int) (v1.UserRevocationsResponse, *http.Response) {
	t.Helper()
	response, err := client.Do(req)
	must(t, err)
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, v1.MaxRevocationBytes+1))
	must(t, err)
	if response.StatusCode != status || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status/cache: %d %q", response.StatusCode, response.Header.Get("Cache-Control"))
	}
	if status != 200 {
		return v1.UserRevocationsResponse{}, response
	}
	if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Content-Encoding") != "" {
		t.Fatal("wrong content metadata")
	}
	decoded, err := v1.DecodeUserRevocationsResponse(raw)
	must(t, err)
	return decoded, response
}

func TestRevocationEndpointMTLSFullDeltaAndSQLiteRecipient(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(strconv.FormatBool(h2), func(t *testing.T) {
			f := newRevocationFixture(t, nil)
			address, client, _ := f.server(t, h2)
			initial, response := decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
			if h2 && response.ProtoMajor != 2 {
				t.Fatal("HTTP/2 not negotiated")
			}
			if !initial.Full || initial.Gap || initial.ServiceID != callerID || len(initial.Entries) != 0 {
				t.Fatal("wrong initial snapshot")
			}
			c := revocation.SQLiteConfig{Path: filepath.Join(t.TempDir(), "recipient.db"), ServiceID: callerID, Epoch: [32]byte{1}, Capacity: 128, MaxBatch: 128}
			must(t, revocation.InitializeSQLite(t.Context(), c))
			recipient, err := revocation.OpenSQLite(t.Context(), c)
			must(t, err)
			defer recipient.Close()
			apply := func(r v1.UserRevocationsResponse) {
				u := revocation.Update{Epoch: c.Epoch, Full: r.Full, Gap: r.Gap, BaseCursor: uint64(r.BaseCursor), Cursor: uint64(r.Cursor), ObservedAt: time.Unix(int64(r.ObservedAt), 0), ValidUntil: time.Unix(int64(r.ValidUntil), 0)}
				for _, e := range r.Entries {
					u.Entries = append(u.Entries, revocation.Entry{Kind: e.Kind, Issuer: e.Issuer, Value: e.Value, ExpiresAt: time.Unix(int64(e.ExpiresAt), 0)})
				}
				must(t, recipient.Apply(t.Context(), u))
			}
			apply(initial)
			identity := delegation.Identity{Issuer: revocationIssuer, Subject: "user", Actor: targetID, Target: callerID, KeyID: "issuer-1", SessionID: "session-1", TokenID: "jti-1", ExpiresAt: time.Now().Add(time.Hour)}
			_, err = recipient.CheckUser(t.Context(), identity)
			must(t, err)
			f.revoke(t, "sid", revocationIssuer, "session-1", "")
			f.revoke(t, "sid", "https://other.example", "other-session", "")
			f.revoke(t, "jti", revocationIssuer, "jti-1", callerID)
			query := "scope=user&cursor=" + strconv.FormatUint(uint64(initial.Cursor), 10) + "&epoch=" + initial.Epoch
			delta, _ := decodeRevocations(t, client, f.request(t, address, query), 200)
			if delta.Full || delta.Gap || len(delta.Entries) != 2 || delta.BaseCursor != initial.Cursor {
				t.Fatal("unfiltered or incomplete delta")
			}
			apply(delta)
			if _, err := recipient.CheckUser(t.Context(), identity); !errors.Is(err, revocation.ErrRevoked) {
				t.Fatal("authenticated delta did not revoke user", err)
			}
			query = "scope=user&cursor=" + strconv.FormatUint(uint64(delta.Cursor), 10) + "&epoch=" + delta.Epoch
			heartbeat, _ := decodeRevocations(t, client, f.request(t, address, query), 200)
			if len(heartbeat.Entries) != 0 || heartbeat.Cursor != delta.Cursor {
				t.Fatal("invalid heartbeat")
			}
			apply(heartbeat)
			gap, _ := decodeRevocations(t, client, f.request(t, address, "scope=user&cursor=18446744073709551615&epoch="+delta.Epoch), 200)
			if !gap.Gap || gap.ValidUntil != gap.ObservedAt || len(gap.Entries) != 0 {
				t.Fatal("gap granted freshness")
			}
			if f.f.replay.count() != 0 || f.f.calls.Load() != 0 || f.checks.Load() != 8 {
				t.Fatal("endpoint spent replay/dispatched/charged policy incorrectly")
			}
		})
	}
}

func TestRevocationEndpointStrictRequestAndCurrentAuthorization(t *testing.T) {
	f := newRevocationFixture(t, nil)
	address, client, _ := f.server(t, false)
	for _, query := range []string{"", "scope=credential", "scope=user&service_id=receiver", "scope=user&scope=user", "scope=user&cursor=1", "scope=user&epoch=" + strings.Repeat("01", 32), "scope=user&cursor=01&epoch=" + strings.Repeat("01", 32), "scope=user&cursor=18446744073709551616&epoch=" + strings.Repeat("01", 32), "scope=user&cursor=1&epoch=" + strings.Repeat("0", 64), "scope=user&cursor=1&epoch=" + strings.Repeat("AB", 32), "scope=user&", "scope=user;cursor=1", "scope=user&cursor=%zz"} {
		// NewRequest accepts malformed query escapes; the endpoint must reject them.
		decodeRevocations(t, client, f.request(t, address, query), 400)
	}
	request := f.request(t, address, "scope=user")
	request.Method = "POST"
	_, response := decodeRevocations(t, client, request, 405)
	if response.Header.Get("Allow") != "GET" {
		t.Fatal("missing Allow")
	}
	request = f.request(t, address, "scope=user")
	request.Body = io.NopCloser(strings.NewReader("x"))
	request.ContentLength = 1
	decodeRevocations(t, client, request, 400)
	request = f.request(t, address, "scope=user")
	request.Header.Set("X-Outgate-Deployment-Grant-ID", "bogus")
	decodeRevocations(t, client, request, 403)
	request = f.request(t, address, "scope=user")
	request.Header.Set("X-Outgate-Caller-Service", targetID)
	decoded, _ := decodeRevocations(t, client, request, 200)
	if decoded.ServiceID != callerID {
		t.Fatal("caller hint selected recipient")
	}
	f.allowed.Store(false)
	decodeRevocations(t, client, f.request(t, address, "scope=user"), 403)
	f.allowed.Store(true)
	change := stateChange(t, f.store)
	_, err := f.store.Revoke(t.Context(), controlstate.Command{OperationID: change.OperationID, Actor: change.Actor, ExpectedRevision: change.ExpectedRevision, Reason: change.Reason, Target: controlstate.Target{Kind: "grant_id", ServiceID: callerID, Value: f.grant.GrantID}})
	must(t, err)
	decodeRevocations(t, client, f.request(t, address, "scope=user"), 403)
}

func TestRevocationEndpointRechecksGrantAndPolicyBeforePublishing(t *testing.T) {
	for _, fault := range []string{"revoke", "deny", "unavailable", "expired", "overlong"} {
		t.Run(fault, func(t *testing.T) {
			f := newRevocationFixture(t, nil)
			var checks atomic.Int32
			f.config.Revocations.Authorize = func(ctx context.Context, _ Peer, _ controlstate.GrantRecord) (time.Time, error) {
				n := checks.Add(1)
				if fault == "revoke" && n == 1 {
					c := stateChange(t, f.store)
					_, err := f.store.Revoke(ctx, controlstate.Command{OperationID: c.OperationID, Actor: c.Actor, ExpectedRevision: c.ExpectedRevision, Reason: c.Reason, Target: controlstate.Target{Kind: "service", ServiceID: callerID}})
					must(t, err)
				}
				if n == 2 {
					switch fault {
					case "deny":
						return time.Time{}, controlstate.ErrDenied
					case "unavailable":
						return time.Time{}, controlstate.ErrUnavailable
					case "expired":
						return time.Now().Add(-time.Second), nil
					case "overlong":
						return time.Now().Add(time.Minute), nil
					}
				}
				return time.Now().Add(time.Second), nil
			}
			address, client, _ := f.server(t, false)
			status := 503
			if fault == "revoke" || fault == "deny" {
				status = 403
			}
			decodeRevocations(t, client, f.request(t, address, "scope=user"), status)
		})
	}
}

func TestRevocationEndpointBoundedBatchEncodingAndDisabledSource(t *testing.T) {
	for _, fault := range []string{"batch", "bytes", "disabled", "closed-store"} {
		t.Run(fault, func(t *testing.T) {
			f := newRevocationFixture(t, func(c *controlstate.Config) {
				if fault == "batch" {
					c.UserRevocations.MaxBatch = 1
				}
				if fault == "disabled" {
					c.UserRevocations = nil
				}
			})
			if fault != "disabled" {
				for i := range 50 {
					value := strconv.Itoa(i)
					if fault == "bytes" {
						value += strings.Repeat("a", 240)
					}
					issuer := revocationIssuer
					if fault == "bytes" { // JSON escaping can exceed the wire bound before the entry bound.
						value = strconv.Itoa(i) + strings.Repeat("<", 240)
					}
					f.revoke(t, "sid", issuer, value, "")
				}
			}
			if fault == "closed-store" {
				must(t, f.store.Close())
			}
			address, client, _ := f.server(t, false)
			status := 503
			if fault == "disabled" {
				status = 403
			}
			decodeRevocations(t, client, f.request(t, address, "scope=user"), status)
		})
	}
}

func TestParseRevocationQueryUint64AndDecodedDuplicate(t *testing.T) {
	epoch := strings.Repeat("01", 32)
	after, _, err := parseRevocationQuery("scope=user&cursor=18446744073709551615&epoch=" + epoch)
	must(t, err)
	if *after != math.MaxUint64 {
		t.Fatal("cursor truncated")
	}
	if _, _, err := parseRevocationQuery("scope=user&%73cope=user"); err == nil {
		t.Fatal("decoded duplicate accepted")
	}
}

func TestRevocationEndpointRatesAndRetainedOwnerAfterHTTP2Reset(t *testing.T) {
	t.Run("rates", func(t *testing.T) {
		for _, global := range []bool{false, true} {
			f := newRevocationFixture(t, nil)
			if global {
				f.config.Revocations.GlobalRate = GlobalRate{PerSecond: 1, Burst: 1}
			} else {
				f.config.Revocations.Callers[callerID] = CallerLimit{PerSecond: 1, Burst: 1}
			}
			address, client, _ := f.server(t, false)
			decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
			_, response := decodeRevocations(t, client, f.request(t, address, "scope=user"), 429)
			if response.Header.Get("Retry-After") != "1" || f.checks.Load() != 2 {
				t.Fatal("rate rejection spent authority work")
			}
		}
	})
	t.Run("HTTP2 reset", func(t *testing.T) {
		f := newRevocationFixture(t, nil)
		entered, release := make(chan struct{}), make(chan struct{})
		defer close(release)
		f.config.Revocations.MaxActive = 1
		f.config.Revocations.Timeout = 300 * time.Millisecond
		f.config.Revocations.Authorize = func(ctx context.Context, _ Peer, _ controlstate.GrantRecord) (time.Time, error) {
			close(entered)
			<-release
			return time.Now().Add(time.Second), nil
		}
		address, client, server := f.server(t, true)
		done := make(chan error, 1)
		go func() {
			response, err := client.Do(f.request(t, address, "scope=user"))
			if response != nil {
				_ = response.Body.Close()
			}
			done <- err
		}()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("policy not entered")
		}
		_, rejected := decodeRevocations(t, client, f.request(t, address, "scope=user"), 429)
		if rejected.ProtoMajor != 2 {
			t.Fatal("pool test did not use HTTP/2")
		}
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("native stream deadline did not reset blocked request")
			}
		case <-time.After(time.Second):
			t.Fatal("blocked callback prevented native timeout")
		}
		endpoint := server.Handler.(*ingressHandler).next.(*handler).revocations
		if len(endpoint.slots) != 1 {
			t.Fatal("stream reset released a live callback slot")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if err := ShutdownServer(ctx, server); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("shutdown ignored actual callback owner", err)
		}
		_, err := f.store.Revision(t.Context())
		must(t, err)
		// Return the checker, then retry shutdown and establish actual cleanup.
		release <- struct{}{}
		retry, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		must(t, ShutdownServer(retry, server))
		if len(endpoint.slots) != 0 {
			t.Fatal("cleanup retained endpoint slot")
		}
	})
}

func TestRevocationEndpointRejectsIncompleteConfiguration(t *testing.T) {
	for _, modify := range []func(*RevocationConfig){func(c *RevocationConfig) { c.Store = nil }, func(c *RevocationConfig) { c.Authorize = nil }, func(c *RevocationConfig) { c.MaxActive = 0 }, func(c *RevocationConfig) { c.Timeout = 3 * time.Second }, func(c *RevocationConfig) { c.GlobalRate = GlobalRate{} }, func(c *RevocationConfig) { c.Callers = nil }} {
		f := newRevocationFixture(t, nil)
		modify(f.config.Revocations)
		if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
			t.Fatal("incomplete endpoint accepted", err)
		}
	}
}

func FuzzParseRevocationQuery(f *testing.F) {
	f.Add("scope=user")
	f.Add("scope=user&cursor=18446744073709551615&epoch=" + strings.Repeat("01", 32))
	f.Add("scope=user&%73cope=user")
	f.Fuzz(func(t *testing.T, raw string) {
		after, epoch, err := parseRevocationQuery(raw)
		if err != nil {
			return
		}
		if after == nil {
			if epoch != [32]byte{} {
				t.Fatal("Full unexpectedly selected epoch")
			}
			return
		}
		canonical := "scope=user&cursor=" + strconv.FormatUint(*after, 10) + "&epoch=" + hex.EncodeToString(epoch[:])
		again, other, err := parseRevocationQuery(canonical)
		if err != nil || *again != *after || epoch != other {
			t.Fatal("query round trip")
		}
	})
}
