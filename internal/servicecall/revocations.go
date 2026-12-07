package servicecall

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/controlstate"
)

// RevocationConfig explicitly enables the user-only reserved service endpoint.
// Authorize supplies current read policy/security health for the EXACT verified
// peer/grant and returns a fresh lease<=5s. It must honor context, have no admission
// side effects and recheck current authority on each call (including recheck).
// Configured source recipient/issuer scope is independently enforced by Store.
// Stores are borrowed: call ShutdownServer and join handlers before closing them.
type RevocationConfig struct {
	Store             *controlstate.Store
	PublicationHealth *controlstate.IssuerPublicationAuthority // current issuer ingestion health for recipient filter
	Authorize         func(context.Context, Peer, controlstate.GrantRecord) (time.Time, error)
	GlobalRate        GlobalRate
	Callers           map[string]CallerLimit
	MaxActive         int
	Timeout           time.Duration // default2s; only tightening is allowed
}

// CredentialRevocationConfig independently enables the credential scope. Authorize
// has the same current peer/grant/policy lease contract as RevocationConfig.
// Credential source health/filter completeness is enforced by Store, independently
// of user issuer publication health. Stores are borrowed until handler shutdown.
type CredentialRevocationConfig struct {
	Store      *controlstate.Store
	Authorize  func(context.Context, Peer, controlstate.GrantRecord) (time.Time, error)
	GlobalRate GlobalRate
	Callers    map[string]CallerLimit
	MaxActive  int
	Timeout    time.Duration
}

func newCredentialRevocationEndpoint(c *CredentialRevocationConfig) (*revocationEndpoint, error) {
	if c == nil {
		return nil, nil
	}
	e, err := newRevocationEndpoint(&RevocationConfig{Store: c.Store, Authorize: c.Authorize, GlobalRate: c.GlobalRate, Callers: c.Callers, MaxActive: c.MaxActive, Timeout: c.Timeout})
	if err == nil {
		e.scope = "credential"
	}
	return e, err
}

type revocationEndpoint struct {
	scope             string
	store             *controlstate.Store
	publicationHealth *controlstate.IssuerPublicationAuthority
	authorize         func(context.Context, Peer, controlstate.GrantRecord) (time.Time, error)
	global            *requestBucket
	callers           map[string]*requestBucket
	slots             chan struct{}
	timeout           time.Duration
}

func newRevocationEndpoint(c *RevocationConfig) (*revocationEndpoint, error) {
	if c == nil {
		return nil, nil
	}
	if c.PublicationHealth != nil && !c.PublicationHealth.Configured() {
		return nil, ErrConfig
	}
	if c.Store == nil || c.Authorize == nil || len(c.Callers) < 1 || len(c.Callers) > 256 || c.MaxActive < 1 || c.MaxActive > 1000 || c.GlobalRate == (GlobalRate{}) {
		return nil, ErrConfig
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	if timeout <= 0 || timeout > 2*time.Second {
		return nil, ErrConfig
	}
	global, err := newRequestBucket(c.GlobalRate)
	if err != nil {
		return nil, ErrConfig
	}
	e := &revocationEndpoint{scope: "user", store: c.Store, publicationHealth: c.PublicationHealth, authorize: c.Authorize, global: global, callers: make(map[string]*requestBucket, len(c.Callers)), slots: make(chan struct{}, c.MaxActive), timeout: timeout}
	for service, limit := range c.Callers {
		if !validID(service, 64) || limit.PerSecond < 1 || limit.PerSecond > 1000000 || limit.Burst < 1 || limit.Burst > 1000000 {
			return nil, ErrConfig
		}
		e.callers[service], err = newRequestBucket(GlobalRate{PerSecond: limit.PerSecond, Burst: limit.Burst})
		if err != nil {
			return nil, ErrConfig
		}
	}
	return e, nil
}

// parseRevocationQuery decodes URI query exactly once, with bounded structure.
// The result selects only synchronization position, never a service or issuer.
func parseRevocationQuery(raw string) (*uint64, [32]byte, error) {
	return parseScopedRevocationQuery(raw, "user")
}

func parseScopedRevocationQuery(raw, scope string) (*uint64, [32]byte, error) {
	var epoch [32]byte
	if len(raw) == 0 || len(raw) > 512 {
		return nil, epoch, ErrConfig
	}
	for _, field := range strings.Split(raw, "&") {
		if key, _, ok := strings.Cut(field, "="); !ok || key == "" {
			return nil, epoch, ErrConfig
		}
	}
	fields, err := url.ParseQuery(raw)
	if err != nil || fields.Get("scope") != scope {
		return nil, epoch, ErrConfig
	}
	for key, values := range fields {
		if key != "scope" && key != "cursor" && key != "epoch" || len(values) != 1 {
			return nil, epoch, ErrConfig
		}
	}
	cursor, hasCursor := fields["cursor"]
	encoded, hasEpoch := fields["epoch"]
	if hasCursor != hasEpoch {
		return nil, epoch, ErrConfig
	}
	if !hasCursor {
		return nil, epoch, nil
	}
	if len(cursor[0]) < 1 || len(cursor[0]) > 20 || len(encoded[0]) != 64 {
		return nil, epoch, ErrConfig
	}
	after, err := strconv.ParseUint(cursor[0], 10, 64)
	if err != nil || strconv.FormatUint(after, 10) != cursor[0] || strings.ToLower(encoded[0]) != encoded[0] {
		return nil, epoch, ErrConfig
	}
	decoded, err := hex.DecodeString(encoded[0])
	if err != nil {
		return nil, epoch, ErrConfig
	}
	copy(epoch[:], decoded)
	if epoch == [32]byte{} {
		return nil, epoch, ErrConfig
	}
	return &after, epoch, nil
}

func revocationReject(w http.ResponseWriter, r *http.Request, status int) {
	w.Header().Set("Cache-Control", "no-store")
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	reject(w, status)
}

func (e *revocationEndpoint) serve(w http.ResponseWriter, r *http.Request, peer Peer, grantID string) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		revocationReject(w, r, http.StatusMethodNotAllowed)
		return
	}
	count := 0
	for _, values := range r.Header {
		count += len(values)
	}
	if count > 100 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Expect") != "" {
		revocationReject(w, r, http.StatusBadRequest)
		return
	}
	after, epoch, err := parseScopedRevocationQuery(r.URL.RawQuery, e.scope)
	if err != nil {
		revocationReject(w, r, http.StatusBadRequest)
		return
	}
	if len(grantID) < 22 || len(grantID) > 128 {
		revocationReject(w, r, http.StatusForbidden)
		return
	}
	grantBytes, err := base64.RawURLEncoding.Strict().DecodeString(grantID)
	if err != nil || len(grantBytes) < 16 || base64.RawURLEncoding.EncodeToString(grantBytes) != grantID {
		revocationReject(w, r, http.StatusForbidden)
		return
	}
	caller := e.callers[peer.ServiceID]
	if caller == nil {
		revocationReject(w, r, http.StatusForbidden)
		return
	}
	if !e.global.take(time.Now()) || !caller.take(time.Now()) {
		revocationReject(w, r, http.StatusTooManyRequests)
		return
	}
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	default:
		revocationReject(w, r, http.StatusTooManyRequests)
		return
	}
	deadline := earliest(time.Now().Add(e.timeout), peer.Certificate.NotAfter)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	controller := http.NewResponseController(w)
	if controller.SetWriteDeadline(deadline) != nil {
		revocationReject(w, r, http.StatusServiceUnavailable)
		return
	}
	defer controller.SetWriteDeadline(time.Time{})
	if controller.SetReadDeadline(deadline) != nil {
		revocationReject(w, r, http.StatusServiceUnavailable)
		return
	}
	defer controller.SetReadDeadline(time.Time{})
	// Native HTTP/2 may supply a non-NoBody reader even for an empty GET.
	// Probe one byte under native deadlines; never drain an unauthorized upload.
	if r.Body != nil && r.Body != http.NoBody {
		var probe [1]byte
		n, readErr := io.ReadFull(r.Body, probe[:])
		if n != 0 || readErr != io.EOF {
			revocationReject(w, r, http.StatusBadRequest)
			return
		}
	}

	// Native HTTP/2 deadlines affect only this stream. On HTTP/1, close the
	// connection at admission expiry even if a cooperative callback returns late.
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		if r.ProtoMajor == 1 {
			if conn, _ := r.Context().Value(ingressConnectionKey{}).(net.Conn); conn != nil {
				_ = conn.Close()
			}
		}
		close(stopped)
	})
	defer func() {
		if !stop() {
			<-stopped
		}
	}()
	check := func() (time.Time, error) {
		identity, err := statePeer(peer)
		if err != nil {
			return time.Time{}, controlstate.ErrDenied
		}
		grant, err := e.store.GrantForPeer(ctx, grantID, identity)
		if err != nil {
			return time.Time{}, err
		}
		until, err := e.authorize(ctx, peer, grant)
		if err != nil {
			return time.Time{}, err
		}
		now := time.Now()
		if until.IsZero() || !now.Before(until) || until.After(now.Add(5*time.Second)) {
			return time.Time{}, controlstate.ErrUnavailable
		}
		if e.publicationHealth != nil {
			issuers, err := e.store.UserRevocationIssuers(peer.ServiceID)
			if err != nil {
				return time.Time{}, err
			}
			health, err := e.publicationHealth.Health(ctx, issuers)
			if err != nil {
				return time.Time{}, err
			}
			until = earliest(until, health)
		}
		return earliest(until, grant.ExpiresAt, peer.Certificate.NotAfter, deadline), nil
	}
	deny := func(err error) {
		status := http.StatusServiceUnavailable
		if errors.Is(err, controlstate.ErrDenied) || errors.Is(err, ErrForbidden) {
			status = http.StatusForbidden
		}
		revocationReject(w, r, status)
	}
	admissionUntil, err := check()
	if err != nil {
		deny(err)
		return
	}
	encoded, validUntil, gap, err := e.snapshot(ctx, peer.ServiceID, after, epoch)
	if err != nil {
		deny(err)
		return
	}
	// Neither a valid source snapshot nor a cached grant grants future authority.
	// Recheck the SAME peer/grant/policy after source/encoding, without rate charge.
	currentUntil, err := check()
	if err != nil {
		deny(err)
		return
	}
	until := earliest(admissionUntil, currentUntil)
	if !gap {
		until = earliest(until, validUntil)
	}
	if ctx.Err() != nil || !time.Now().Before(until) {
		revocationReject(w, r, http.StatusServiceUnavailable)
		return
	}
	if controller.SetWriteDeadline(until) != nil {
		revocationReject(w, r, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(encoded); err == nil {
		// Flush small HTTP/1 responses before clearing native deadlines/releasing
		// the slot: server finishRequest must not become an unbounded body writer.
		_ = controller.Flush()
	}
}

// snapshot uses only SDK wire definitions. Both codecs preflight complete JSON
// size before allocating the serialized body; oversized sources cannot paginate.
func (e *revocationEndpoint) snapshot(ctx context.Context, service string, after *uint64, epoch [32]byte) ([]byte, time.Time, bool, error) {
	if e.scope == "credential" {
		snapshot, err := e.store.CredentialRevocations(ctx, controlstate.CredentialRevocationQuery{ServiceID: service, After: after, Epoch: epoch})
		if err != nil {
			return nil, time.Time{}, false, err
		}
		response := v1.CredentialRevocationsResponse{ServiceID: service, Scope: "credential", Epoch: hex.EncodeToString(snapshot.Epoch[:]), Full: after == nil, Gap: snapshot.RequiresFull, Cursor: v1.U64(snapshot.Cursor), ObservedAt: v1.U64(snapshot.ObservedAt.Unix()), Entries: []v1.CredentialRevocationEntry{}}
		if after != nil {
			response.BaseCursor = v1.U64(*after)
		}
		if snapshot.RequiresFull {
			response.Full = false
			response.ValidUntil = response.ObservedAt
		} else {
			response.ValidUntil = v1.U64(snapshot.ValidUntil.Unix())
			for _, item := range snapshot.Items {
				response.Entries = append(response.Entries, v1.CredentialRevocationEntry{Kind: item.Kind, ServiceID: item.ServiceID, Value: item.Value})
			}
		}
		encoded, err := v1.EncodeCredentialRevocationsResponse(response)
		return encoded, snapshot.ValidUntil, snapshot.RequiresFull, err
	}
	snapshot, err := e.store.UserRevocations(ctx, controlstate.UserRevocationQuery{ServiceID: service, After: after, Epoch: epoch})
	if err != nil {
		return nil, time.Time{}, false, err
	}
	response := v1.UserRevocationsResponse{ServiceID: service, Scope: "user", Epoch: hex.EncodeToString(snapshot.Epoch[:]), Full: after == nil, Gap: snapshot.RequiresFull, Cursor: v1.U64(snapshot.Revision), ObservedAt: v1.U64(snapshot.ObservedAt.Unix()), Entries: []v1.UserRevocationEntry{}}
	if after != nil {
		response.BaseCursor = v1.U64(*after)
	}
	if snapshot.RequiresFull {
		response.Full = false
		response.ValidUntil = response.ObservedAt
	} else {
		response.ValidUntil = v1.U64(snapshot.ValidUntil.Unix())
		for _, item := range snapshot.Items {
			response.Entries = append(response.Entries, v1.UserRevocationEntry{Kind: item.Kind, Issuer: item.Issuer, Value: item.Value, ExpiresAt: v1.U64(item.ExpiresAt.Unix())})
		}
	}
	encoded, err := v1.EncodeUserRevocationsResponse(response)
	if err != nil {
		return nil, time.Time{}, false, err
	}
	return encoded, snapshot.ValidUntil, snapshot.RequiresFull, nil
}
