package servicecall

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/controlstate"
)

const sessionRevocationPath = "/outgate/session-revocations"

// SessionRevocationConfig explicitly enables issuer ingestion. Store is borrowed;
// Authorize supplies current exact issuer/kind/profile/retirement authority. It
// must honor context. Preserve Handler/ConnContext and call ShutdownServer before
// closing stores, including after native HTTP/2 reset or a timed-out shutdown.
// A shared SQLite runtime installs its own Store; subordinate overrides fail.
type SessionRevocationConfig struct {
	Store      *controlstate.Store
	Authority  *controlstate.IssuerPublicationAuthority // mutually exclusive with custom Authorize
	Authorize  func(context.Context, Peer, controlstate.GrantRecord, controlstate.UserRevocation) (controlstate.PublisherPolicy, error)
	GlobalRate GlobalRate
	Callers    map[string]CallerLimit
	MaxActive  int
	Timeout    time.Duration // default2s; only tightening is allowed
}

type sessionRevocationEndpoint struct {
	publisher *controlstate.UserPublisher
	global    *requestBucket
	callers   map[string]*requestBucket
	slots     chan struct{}
	timeout   time.Duration
}

func newSessionRevocationEndpoint(c *SessionRevocationConfig, domain string) (*sessionRevocationEndpoint, error) {
	if c == nil {
		return nil, nil
	}
	if c.MaxActive < 1 || c.MaxActive > 1000 || c.GlobalRate == (GlobalRate{}) || len(c.Callers) < 1 || len(c.Callers) > 256 {
		return nil, ErrConfig
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	if timeout <= 0 || timeout > 2*time.Second {
		return nil, ErrConfig
	}
	authorize := c.Authorize
	if c.Authority != nil {
		if authorize != nil || !c.Authority.Configured() {
			return nil, ErrConfig
		}
		authorize = c.Authority.Authorize
	}
	publisher, err := controlstate.NewUserPublisher(controlstate.UserPublisherConfig{Store: c.Store, TrustDomain: domain, Authorize: authorize})
	if err != nil {
		return nil, ErrConfig
	}
	global, err := newRequestBucket(c.GlobalRate)
	if err != nil {
		return nil, ErrConfig
	}
	e := &sessionRevocationEndpoint{publisher: publisher, global: global, callers: make(map[string]*requestBucket, len(c.Callers)), slots: make(chan struct{}, c.MaxActive), timeout: timeout}
	for service, limit := range c.Callers {
		if !validID(service, 64) || limit.PerSecond < 1 || limit.PerSecond > 1000000 || limit.Burst < 1 || limit.Burst > 1000000 {
			return nil, ErrConfig
		}
		bucket, err := newRequestBucket(GlobalRate{PerSecond: limit.PerSecond, Burst: limit.Burst})
		if err != nil {
			return nil, ErrConfig
		}
		e.callers[service] = bucket
	}
	return e, nil
}

// singleSessionHeader also rejects duplicates with differently cased map keys.
func singleSessionHeader(h http.Header, name string, required bool) (string, bool) {
	value := ""
	count := 0
	for key, values := range h {
		if strings.EqualFold(key, name) {
			count += len(values)
			if len(values) == 1 {
				value = values[0]
			} else {
				return "", false
			}
		}
	}
	return value, count == 1 && value != "" || !required && count == 0
}

func sessionKeyCode(key string, now time.Time) string {
	if v1.ValidateSessionRevocationKey(key) != nil {
		return "invalid_request"
	}
	id, err := uuid.Parse(key)
	if err != nil {
		return "invalid_request"
	}
	sec, nsec := id.Time().UnixTime()
	created := time.Unix(sec, nsec)
	if created.After(now.Add(30 * time.Second)) {
		return "invalid_request"
	}
	if created.Before(now.Add(-30 * 24 * time.Hour)) {
		return "operation_expired"
	}
	return ""
}

func sessionError(w http.ResponseWriter, r *http.Request, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	if status == 429 || status == 503 {
		w.Header().Set("Retry-After", "1")
	}
	data, err := v1.EncodeSessionRevocationError(v1.SessionRevocationError{Code: code})
	if err != nil {
		panic("invalid internal session revocation error code")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	if _, err := w.Write(data); err == nil {
		_ = http.NewResponseController(w).Flush()
	}
}

func sessionMutationError(err error) (int, string) {
	switch {
	case errors.Is(err, controlstate.ErrDenied):
		return 403, "forbidden"
	case errors.Is(err, controlstate.ErrConfig):
		return 400, "invalid_request"
	case errors.Is(err, controlstate.ErrEpochMismatch):
		return 409, "epoch_mismatch"
	case errors.Is(err, controlstate.ErrRevisionConflict):
		return 409, "revision_conflict"
	case errors.Is(err, controlstate.ErrOperationConflict):
		return 409, "operation_conflict"
	default:
		return 503, "unavailable"
	}
}

func (e *sessionRevocationEndpoint) serve(w http.ResponseWriter, r *http.Request, peer Peer) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int, code string) { sessionError(w, r, status, code) }
	// The listener's common metadata validator bounds names, UTF-8/control bytes,
	// header section and URI before any body read or publisher authority callback.
	if _, _, err := requestMetadata(r); err != nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(400, "invalid_request")
		return
	}
	count := 0
	for _, values := range r.Header {
		count += len(values)
	}
	if count > 100 || len(r.Trailer) != 0 {
		fail(400, "invalid_request")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(405, "method_not_allowed")
		return
	}
	media, ok := singleSessionHeader(r.Header, "Content-Type", true)
	if !ok || media != "application/json" {
		fail(415, "unsupported_media_type")
		return
	}
	if _, present := r.Header["Content-Encoding"]; present {
		fail(415, "unsupported_media_type")
		return
	}
	if _, ok := singleSessionHeader(r.Header, "Content-Encoding", false); !ok || r.Header.Get("Content-Encoding") != "" {
		fail(415, "unsupported_media_type")
		return
	}
	if r.ContentLength > v1.MaxSessionRevocationBytes {
		fail(413, "body_too_large")
		return
	}
	if r.Header.Get("Expect") != "" {
		fail(400, "invalid_request")
		return
	}
	grant, ok := singleSessionHeader(r.Header, "X-Outgate-Deployment-Grant-ID", true)
	if !ok {
		fail(403, "forbidden")
		return
	}
	key, ok := singleSessionHeader(r.Header, "Idempotency-Key", true)
	if !ok {
		fail(400, "invalid_request")
		return
	}
	if code := sessionKeyCode(key, time.Now()); code != "" {
		status := 400
		if code == "operation_expired" {
			status = 409
		}
		fail(status, code)
		return
	}
	caller := e.callers[peer.ServiceID]
	if caller == nil {
		fail(403, "forbidden")
		return
	}
	if !e.global.take(time.Now()) || !caller.take(time.Now()) {
		fail(429, "rate_limited")
		return
	}
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	default:
		fail(429, "rate_limited")
		return
	}
	ctx := r.Context()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	if r.Body == nil {
		fail(400, "invalid_request")
		return
	}
	// Fixed allocation, independent of declared/chunked length. Close is joined
	// before releasing the slot; rejected HTTP/1 uploads are never implicitly drained.
	defer r.Body.Close()
	var body [v1.MaxSessionRevocationBytes + 1]byte
	n, err := io.ReadFull(r.Body, body[:])
	if n > v1.MaxSessionRevocationBytes {
		fail(413, "body_too_large")
		return
	}
	if err != io.EOF && err != io.ErrUnexpectedEOF {
		fail(400, "invalid_request")
		return
	}
	if len(r.Trailer) != 0 {
		fail(400, "invalid_request")
		return
	}
	request, err := v1.DecodeSessionRevocationRequest(body[:n])
	if err != nil {
		fail(400, "invalid_request")
		return
	}
	match, ok := singleSessionHeader(r.Header, "If-Match", false)
	if !ok || match != "" && match != "\""+strconv.FormatUint(uint64(request.ExpectedRevision), 10)+"\"" {
		fail(400, "invalid_request")
		return
	}
	reason, ok := singleSessionHeader(r.Header, "X-Outgate-Change-Reason", false)
	if !ok || reason != "" && reason != request.Reason {
		fail(400, "invalid_request")
		return
	}
	// Window is current again after a slow body and before any committed lookup.
	if code := sessionKeyCode(key, time.Now()); code != "" {
		status := 400
		if code == "operation_expired" {
			status = 409
		}
		fail(status, code)
		return
	}
	var epoch [32]byte
	decoded, _ := hex.DecodeString(request.Epoch)
	copy(epoch[:], decoded)
	receipt, err := e.publisher.Publish(ctx, r.TLS, grant, controlstate.UserPublication{OperationID: key, Epoch: epoch, ExpectedRevision: uint64(request.ExpectedRevision), Reason: request.Reason, Item: controlstate.UserRevocation{Kind: request.Kind, Issuer: request.Issuer, Value: request.Value, RecipientService: request.RecipientService, ExpiresAt: time.Unix(int64(request.ExpiresAt), 0)}})
	if err != nil {
		status, code := sessionMutationError(err)
		fail(status, code)
		return
	}
	encoded, err := v1.EncodeSessionRevocationReceipt(v1.SessionRevocationReceipt{OperationID: receipt.OperationID, Epoch: hex.EncodeToString(receipt.Epoch[:]), Revision: v1.U64(receipt.Revision)})
	if err != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
		fail(503, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
	w.WriteHeader(200)
	if _, err := w.Write(encoded); err == nil {
		_ = controller.Flush()
	}
}

// sessionDeadlineKey marks requests whose runtime failures need safe JSON and
// whose native deadline must start before shared readiness/store callbacks.
type sessionDeadlineKey struct{}

func sessionIngress(w http.ResponseWriter, r *http.Request, timeout time.Duration) (*http.Request, func(), bool) {
	deadline := time.Now().Add(timeout)
	if parent, ok := r.Context().Deadline(); ok {
		deadline = earliest(deadline, parent)
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		deadline = earliest(deadline, r.TLS.PeerCertificates[0].NotAfter)
	}
	ctx, cancel := context.WithDeadline(context.WithValue(r.Context(), sessionDeadlineKey{}, true), deadline)
	controller := http.NewResponseController(w)
	if controller.SetWriteDeadline(deadline) != nil || controller.SetReadDeadline(deadline) != nil {
		cancel()
		sessionError(w, r, 503, "unavailable")
		return r, func() {}, false
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		if r.ProtoMajor == 1 {
			if conn, _ := r.Context().Value(ingressConnectionKey{}).(net.Conn); conn != nil {
				_ = conn.Close()
			}
		}
		close(stopped)
	})
	cleanup := func() {
		if !stop() {
			<-stopped
		}
		cancel()
		_ = controller.SetReadDeadline(time.Time{})
		_ = controller.SetWriteDeadline(time.Time{})
	}
	return r.WithContext(ctx), cleanup, true
}

// RejectRuntime preserves safe issuer error documents when an owned runtime
// rejects before service dispatch (readiness, shutdown or aggregate capacity).
func RejectRuntime(w http.ResponseWriter, r *http.Request, status int) {
	if enabled, _ := r.Context().Value(sessionDeadlineKey{}).(bool); enabled {
		if status == http.StatusTooManyRequests {
			sessionError(w, r, 429, "rate_limited")
		} else {
			sessionError(w, r, 503, "unavailable")
		}
		return
	}
	rejectRequest(w, r, status)
}
