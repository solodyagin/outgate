package servicecall

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/controlstate"
)

func newPublicationFixture(t *testing.T) *revocationFixture {
	t.Helper()
	f := newRevocationFixture(t, func(c *controlstate.Config) { c.UserRevocations.Principals[callerID] = []string{revocationIssuer} })
	retention := time.Now().UTC().Truncate(time.Second).Add(30 * time.Minute)
	f.config.SessionRevocations = &SessionRevocationConfig{Store: f.store, MaxActive: 4, GlobalRate: GlobalRate{PerSecond: 1000, Burst: 1000}, Callers: map[string]CallerLimit{callerID: {PerSecond: 1000, Burst: 1000}}, Authorize: func(ctx context.Context, peer Peer, grant controlstate.GrantRecord, item controlstate.UserRevocation) (controlstate.PublisherPolicy, error) {
		f.checks.Add(1)
		if !f.allowed.Load() || peer.ServiceID != callerID || grant.GrantID != f.grant.GrantID || item.Issuer != revocationIssuer {
			return controlstate.PublisherPolicy{}, controlstate.ErrDenied
		}
		return controlstate.PublisherPolicy{ValidUntil: time.Now().Add(time.Second), SessionRevoke: true, KeyRevoke: true, RetainUntil: retention, PermanentKeyRetirement: true}, nil
	}}
	return f
}
func publicationDocument(t *testing.T, f *revocationFixture) v1.SessionRevocationRequest {
	t.Helper()
	return v1.SessionRevocationRequest{Epoch: strings.Repeat("01", 1) + strings.Repeat("00", 31), ExpectedRevision: v1.U64(stateChange(t, f.store).ExpectedRevision), Reason: "logout", Kind: "sid", Issuer: revocationIssuer, Value: "private-session", ExpiresAt: v1.U64(time.Now().Truncate(time.Second).Add(time.Hour).Unix())}
}
func publicationRequest(t *testing.T, f *revocationFixture, address, key string, doc v1.SessionRevocationRequest) *http.Request {
	t.Helper()
	data, err := v1.EncodeSessionRevocationRequest(doc)
	must(t, err)
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address+sessionRevocationPath, strings.NewReader(string(data)))
	must(t, err)
	r.GetBody = nil // never authorize transport retry of this command
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", key)
	r.Header.Set("X-Outgate-Deployment-Grant-ID", f.grant.GrantID)
	return r
}
func publicationKey(t *testing.T) string {
	t.Helper()
	key, err := uuid.NewV7()
	must(t, err)
	return key.String()
}
func publicationResponse(t *testing.T, client *http.Client, r *http.Request, status int, code string) v1.SessionRevocationReceipt {
	t.Helper()
	response, err := client.Do(r)
	must(t, err)
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, v1.MaxSessionRevocationBytes+1))
	must(t, err)
	if response.StatusCode != status || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Content-Encoding") != "" {
		t.Fatalf("publication status/metadata: %d %q", response.StatusCode, raw)
	}
	if status != 200 {
		safe, err := v1.DecodeSessionRevocationError(raw)
		must(t, err)
		if safe.Code != code {
			t.Fatal("wrong safe error", safe.Code, code)
		}
		if (status == 429 || status == 503) && response.Header.Get("Retry-After") != "1" {
			t.Fatal("missing retry-after")
		}
		return v1.SessionRevocationReceipt{}
	}
	result, err := v1.DecodeSessionRevocationReceipt(raw)
	must(t, err)
	return result
}

func TestSessionPublicationCommitRetryAndCurrentAuthority(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprint(h2), func(t *testing.T) {
			f := newPublicationFixture(t)
			address, client, _ := f.server(t, h2)
			doc := publicationDocument(t, f)
			key := publicationKey(t)
			r := publicationRequest(t, f, address, key, doc)
			r.Header.Set("If-Match", "\""+strconv.FormatUint(uint64(doc.ExpectedRevision), 10)+"\"")
			r.Header.Set("X-Outgate-Change-Reason", doc.Reason)
			first := publicationResponse(t, client, r, 200, "")
			again := publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 200, "")
			if first != again || first.OperationID != key || first.Epoch != doc.Epoch || first.Revision != doc.ExpectedRevision+1 {
				t.Fatal("operation binding lost")
			}
			changed := doc
			changed.Reason = "changed"
			publicationResponse(t, client, publicationRequest(t, f, address, key, changed), 409, "operation_conflict")
			publicationResponse(t, client, publicationRequest(t, f, address, publicationKey(t), doc), 409, "revision_conflict")
			changed = doc
			changed.Epoch = hex.EncodeToString(make([]byte, 32))
			changed.Epoch = "02" + changed.Epoch[2:]
			publicationResponse(t, client, publicationRequest(t, f, address, key, changed), 409, "epoch_mismatch")
			f.allowed.Store(false)
			publicationResponse(t, client, publicationRequest(t, f, address, key, doc), 403, "forbidden")
			if f.f.replay.count() != 0 || f.f.calls.Load() != 0 {
				t.Fatal("publisher reached business replay/dispatch")
			}
			events, err := f.store.Events(t.Context(), 0, 10)
			must(t, err)
			if len(events) != 2 {
				t.Fatal("retry/denial added audit")
			}
		})
	}
}

func TestSessionPublicationRejectsBoundedInvalidInput(t *testing.T) {
	cases := []struct {
		name   string
		status int
		code   string
		modify func(*http.Request)
	}{
		{"method", 405, "method_not_allowed", func(r *http.Request) { r.Method = http.MethodGet }},
		{"query", 400, "invalid_request", func(r *http.Request) { r.URL.RawQuery = "scope=user" }},
		{"bare-query", 400, "invalid_request", func(r *http.Request) { r.URL.ForceQuery = true }},
		{"media", 415, "unsupported_media_type", func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }},
		{"compression", 415, "unsupported_media_type", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{"key-missing", 400, "invalid_request", func(r *http.Request) { r.Header.Del("Idempotency-Key") }},
		{"key-duplicate", 400, "invalid_request", func(r *http.Request) { r.Header.Add("Idempotency-Key", publicationKey(t)) }},
		{"key-future", 400, "invalid_request", func(r *http.Request) { r.Header.Set("Idempotency-Key", keyAt(t, time.Now().Add(time.Minute))) }},
		{"key-expired", 409, "operation_expired", func(r *http.Request) { r.Header.Set("Idempotency-Key", keyAt(t, time.Now().Add(-31*24*time.Hour))) }},
		{"grant-missing", 403, "forbidden", func(r *http.Request) { r.Header.Del("X-Outgate-Deployment-Grant-ID") }},
		{"grant-duplicate", 400, "invalid_request", func(r *http.Request) { r.Header.Add("X-Outgate-Deployment-Grant-ID", "foreign") }},
		{"grant-foreign", 403, "forbidden", func(r *http.Request) { r.Header.Set("X-Outgate-Deployment-Grant-ID", strings.Repeat("a", 22)) }},
		{"weak-match", 400, "invalid_request", func(r *http.Request) { r.Header.Set("If-Match", "W/\"2\"") }},
		{"match-duplicate", 400, "invalid_request", func(r *http.Request) { r.Header.Add("If-Match", "\"2\""); r.Header.Add("If-Match", "\"2\"") }},
		{"reason", 400, "invalid_request", func(r *http.Request) { r.Header.Set("X-Outgate-Change-Reason", "other") }},
		{"headers", 400, "invalid_request", func(r *http.Request) {
			for i := range 101 {
				r.Header.Set(fmt.Sprintf("X-Test-%d", i), "x")
			}
		}},
		{"header-bytes", 400, "invalid_request", func(r *http.Request) { r.Header.Set("X-Test", strings.Repeat("a", 32700)) }},
		{"json", 400, "invalid_request", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(`{"actor":"fake"}`))
			r.ContentLength = -1
		}},
		{"oversize-known", 413, "body_too_large", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Repeat(" ", 8193)))
			r.ContentLength = 8193
		}},
		{"oversize-chunked", 413, "body_too_large", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Repeat(" ", 8193)))
			r.ContentLength = -1
		}},
	}
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprint(h2), func(t *testing.T) {
			f := newPublicationFixture(t)
			address, client, _ := f.server(t, h2)
			doc := publicationDocument(t, f)
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					r := publicationRequest(t, f, address, publicationKey(t), doc)
					c.modify(r)
					if h2 && c.name == "header-bytes" {
						response, err := client.Do(r)
						if response != nil {
							response.Body.Close()
						}
						if err == nil {
							t.Fatal("HTTP/2 did not reject oversized header list")
						}
						return
					}
					publicationResponse(t, client, r, c.status, c.code)
				})
			}
			rev, err := f.store.Revision(t.Context())
			must(t, err)
			if rev != uint64(doc.ExpectedRevision) {
				t.Fatal("invalid request mutated source")
			}
		})
	}
}
func keyAt(t *testing.T, when time.Time) string {
	t.Helper()
	id, err := uuid.NewV7()
	must(t, err)
	stamp := uint64(when.UnixMilli())
	for i := 5; i >= 0; i-- {
		id[i] = byte(stamp)
		stamp >>= 8
	}
	return id.String()
}
func TestSessionKeyWindowExactBoundaries(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	for _, c := range []struct {
		at   time.Time
		code string
	}{{now.Add(30 * time.Second), ""}, {now.Add(30*time.Second + time.Millisecond), "invalid_request"}, {now.Add(-30 * 24 * time.Hour), ""}, {now.Add(-30*24*time.Hour - time.Millisecond), "operation_expired"}} {
		if code := sessionKeyCode(keyAt(t, c.at), now); code != c.code {
			t.Fatal("window boundary", code, c.code)
		}
	}
}
func TestSessionPublicationIncompleteConfiguration(t *testing.T) {
	for _, modify := range []func(*SessionRevocationConfig){func(c *SessionRevocationConfig) { c.Store = nil }, func(c *SessionRevocationConfig) { c.Authorize = nil }, func(c *SessionRevocationConfig) { c.MaxActive = 0 }, func(c *SessionRevocationConfig) { c.Timeout = 3 * time.Second }, func(c *SessionRevocationConfig) { c.GlobalRate = GlobalRate{} }, func(c *SessionRevocationConfig) { c.Callers = nil }} {
		f := newPublicationFixture(t)
		modify(f.config.SessionRevocations)
		if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
			t.Fatal("incomplete publisher accepted", err)
		}
	}
}

func TestSessionPublicationExactBodyBoundAndReservedVariants(t *testing.T) {
	f := newPublicationFixture(t)
	address, client, _ := f.server(t, false)
	doc := publicationDocument(t, f)
	key := publicationKey(t)
	r := publicationRequest(t, f, address, key, doc)
	data, err := v1.EncodeSessionRevocationRequest(doc)
	must(t, err)
	r.Body = io.NopCloser(strings.NewReader(string(data) + strings.Repeat(" ", 8192-len(data))))
	r.ContentLength = -1
	publicationResponse(t, client, r, 200, "")
	for _, path := range []string{sessionRevocationPath + "/other", "/outgate/%73ession-revocations"} {
		r := publicationRequest(t, f, address, key, doc)
		r.URL.Path = path
		r.URL.RawPath = ""
		if strings.Contains(path, "%73") {
			r.URL.Path = sessionRevocationPath
			r.URL.RawPath = path
		}
		response, err := client.Do(r)
		must(t, err)
		response.Body.Close()
		if response.StatusCode != 404 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("reserved variant dispatched", response.StatusCode)
		}
	}
	if f.f.replay.count() != 0 || f.f.calls.Load() != 0 {
		t.Fatal("reserved variants reached dispatch")
	}
}
