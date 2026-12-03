package controlstate

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/solodyagin/outgate/internal/peeridentity"
)

const userPublicationAction = "user_published"

var (
	ErrEpochMismatch     = errors.New("outgate: publisher epoch mismatch")
	ErrRevisionConflict  = errors.New("outgate: publisher revision conflict")
	ErrOperationConflict = errors.New("outgate: publisher operation conflict")
)

// PublisherPolicy is supplied only by the installed authority for the exact
// verified peer, grant and item passed to Authorize. RetainUntil must cover ALL
// affected claims/sessions plus skew; it is an absolute trusted deadline, never
// a TTL inferred from the request. Key retirement must be permanent.
type PublisherPolicy struct {
	ValidUntil               time.Time
	SessionRevoke, KeyRevoke bool
	RetainUntil              time.Time
	PermanentKeyRetirement   bool
	current                  func() error // concrete issuer authority generation/health fence; never wire input
}

// UserPublisherConfig is trusted installation input. Authorize must check current
// exact issuer/kind scope and profile/retirement health on EVERY call, including
// retries, honor context, and never log raw item values. It executes before the
// transaction; the store rechecks durable credentials/source fences inside it.
// Stores are borrowed; owners must join calls before closing them.
type UserPublisherConfig struct {
	Store       *Store
	TrustDomain string
	Authorize   func(context.Context, peeridentity.Peer, GrantRecord, UserRevocation) (PublisherPolicy, error)
}

type UserPublisher struct{ config UserPublisherConfig }

func NewUserPublisher(c UserPublisherConfig) (*UserPublisher, error) {
	if c.Store == nil || !peeridentity.ValidTrustDomain(c.TrustDomain) || c.Authorize == nil || c.Store.config.UserRevocations == nil {
		return nil, ErrConfig
	}
	return &UserPublisher{config: c}, nil
}

// UserPublication is a storage-domain command, not the wire request. Actor and
// certificate/permission assertions are deliberately absent. OperationID comes
// from the adapter's single validated Idempotency-Key, never from a body override.
type UserPublication struct {
	OperationID      string
	Epoch            [32]byte
	ExpectedRevision uint64
	Reason           string
	Item             UserRevocation
}

// UserPublicationReceipt contains only safe durable operation metadata.
type UserPublicationReceipt struct {
	OperationID string
	Epoch       [32]byte
	Revision    uint64
}

// Publish derives actor/SPKI/serial from verified TLS state itself. The adapter
// must supply actual connection state, impose rate/owned concurrency/native I/O
// bounds and validate headers/body/UUID window. This method independently checks
// the operation window too, but is not an HTTP endpoint or TLS chain verifier.
func (p *UserPublisher) Publish(ctx context.Context, state *tls.ConnectionState, grantID string, command UserPublication) (UserPublicationReceipt, error) {
	if p == nil || p.config.Store == nil || p.config.Authorize == nil {
		return UserPublicationReceipt{}, ErrConfig
	}
	s := p.config.Store
	started := time.Now().UTC()
	ctx, cancel := context.WithDeadline(ctx, started.Add(5*time.Second))
	defer cancel()
	peer, ok := peeridentity.Read(state, p.config.TrustDomain, started)
	if !ok || peer.Certificate.SerialNumber == nil {
		return UserPublicationReceipt{}, ErrDenied
	}
	identity := GrantPeer{ServiceID: peer.ServiceID, InstanceID: peer.InstanceID, SPKI: hex.EncodeToString(peer.SPKI[:]), CertificateSerial: peer.Certificate.SerialNumber.Text(16)}
	c := Change{OperationID: command.OperationID, Actor: peer.ServiceID, ExpectedRevision: command.ExpectedRevision, Reason: command.Reason}
	item := command.Item
	item.ExpiresAt = item.ExpiresAt.UTC()
	if !c.valid(started) || !validUserRevocation(item) {
		return UserPublicationReceipt{}, ErrConfig
	}
	if !slices.Contains(s.config.UserRevocations.Principals[peer.ServiceID], item.Issuer) {
		return UserPublicationReceipt{}, ErrDenied
	}
	if item.Kind == "jti" && !slices.Contains(s.config.UserRevocations.Recipients[item.RecipientService], item.Issuer) {
		return UserPublicationReceipt{}, ErrConfig
	}
	grant, err := s.GrantForPeer(ctx, grantID, identity)
	if err != nil {
		return UserPublicationReceipt{}, err
	}
	policy, err := p.config.Authorize(ctx, peer, grant, item)
	if err != nil {
		if errors.Is(err, ErrDenied) {
			return UserPublicationReceipt{}, ErrDenied
		}
		return UserPublicationReceipt{}, ErrUnavailable
	}
	if !policy.SessionRevoke || item.Kind == "issuer_key" && !policy.KeyRevoke {
		return UserPublicationReceipt{}, ErrDenied
	}
	// Validate the authority response, then cap the entire call at five seconds
	// from invocation. A slow callback cannot manufacture a new request budget.
	if policy.ValidUntil.IsZero() || policy.ValidUntil.After(time.Now().Add(5*time.Second)) {
		return UserPublicationReceipt{}, ErrUnavailable
	}
	until := policy.ValidUntil
	for _, bound := range []time.Time{peer.Certificate.NotAfter, grant.ExpiresAt} {
		if bound.Before(until) {
			until = bound
		}
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	final := func() error {
		now := time.Now().UTC()
		if ctx.Err() != nil || now.Before(started) || !now.Before(until) {
			return ErrUnavailable
		}
		if policy.current != nil {
			return policy.current()
		}
		return nil
	}
	if err := final(); err != nil {
		return UserPublicationReceipt{}, err
	}
	const action = userPublicationAction
	// Authentication details and policy leases are excluded: rotation does not
	// change the stable actor or the normalized operation fingerprint.
	request := struct {
		Action string
		Change Change
		Epoch  [32]byte
		Item   UserRevocation
	}{action, c, command.Epoch, item}
	data, _, err := s.securityMutationWithPolicy(ctx, c, action, request,
		func(tx *sql.Tx, now time.Time) error {
			if err := final(); err != nil {
				return err
			}
			if _, _, err := s.grantForPeer(ctx, tx, grantID, identity); err != nil {
				return err
			}
			if err := s.userRevocationState(ctx, tx, now); err != nil {
				return err
			}
			if !slices.Contains(s.config.UserRevocations.Principals[peer.ServiceID], item.Issuer) {
				return ErrDenied
			}
			if command.Epoch != s.config.Epoch {
				return ErrEpochMismatch
			}
			return nil
		},
		func(tx *sql.Tx, next uint64, now time.Time) ([]byte, Target, error) {
			// Only new mutations apply retention. Exact authorized retries must
			// preserve the receipt after original expiry/CAS has passed.
			if policy.RetainUntil.IsZero() {
				return nil, Target{}, ErrUnavailable
			}
			if item.Kind == "issuer_key" && !policy.PermanentKeyRetirement {
				return nil, Target{}, ErrConfig
			}
			if item.ExpiresAt.Before(policy.RetainUntil) {
				return nil, Target{}, ErrConfig
			}
			if _, _, err := s.applyUserRevocation(ctx, tx, next, now, item); err != nil {
				return nil, Target{}, err
			}
			result, err := json.Marshal(UserPublicationReceipt{OperationID: c.OperationID, Epoch: command.Epoch, Revision: next})
			return result, Target{}, err
		}, mutationPolicy{final: final, privateAudit: true, revisionConflict: ErrRevisionConflict})
	if errors.Is(err, ErrConflict) {
		return UserPublicationReceipt{}, ErrOperationConflict
	}
	if err != nil {
		return UserPublicationReceipt{}, err
	}
	if err := final(); err != nil {
		return UserPublicationReceipt{}, err
	}
	var result UserPublicationReceipt
	if json.Unmarshal(data, &result) != nil || result.OperationID != c.OperationID || result.Epoch != command.Epoch || result.Revision == 0 {
		return UserPublicationReceipt{}, ErrUnavailable
	}
	return result, nil
}
