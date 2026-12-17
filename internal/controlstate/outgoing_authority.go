package controlstate

import (
	"context"
	"database/sql"
)

// OutgoingAccess is a public credential and policy view from one transaction.
// The private lease identifies the exact live registration used for the read.
type OutgoingAccess struct {
	Grant    GrantRecord
	Peer     GrantPeer
	Access   AccessSnapshot
	Revision uint64
	lease    *RegistrationLease
}

func (s *Store) ReadOutgoingAccess(ctx context.Context, instance, signingKey string) (OutgoingAccess, error) {
	s.registrationMu.Lock()
	lease := s.registrations[instance]
	s.registrationMu.Unlock()
	if lease == nil {
		return OutgoingAccess{}, ErrDenied
	}
	key := Target{Kind: "hmac_key_id", ServiceID: lease.peer.ServiceID, Value: signingKey}
	if !key.valid() {
		return OutgoingAccess{}, ErrDenied
	}
	conn, err := s.connection(ctx)
	if err != nil {
		return OutgoingAccess{}, err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return OutgoingAccess{}, ErrUnavailable
	}
	defer tx.Rollback()
	revision, err := s.metadata(ctx, tx)
	if err != nil {
		return OutgoingAccess{}, err
	}
	grant, _, err := s.grantForPeer(ctx, tx, lease.grantID, lease.peer)
	if err != nil {
		return OutgoingAccess{}, err
	}
	revoked, err := revokedIn(ctx, tx, key)
	if err != nil || revoked || grant.CredentialGeneration == 0 {
		return OutgoingAccess{}, ErrDenied
	}
	access, err := s.readAccess(ctx, tx)
	if err != nil {
		return OutgoingAccess{}, err
	}
	if err = s.checkFiles(); err != nil {
		return OutgoingAccess{}, err
	}
	return OutgoingAccess{Grant: grant, Peer: lease.peer, Access: access, Revision: revision, lease: lease}, nil
}

// CheckOutgoingAccess rejects a view superseded during publication preparation.
func (s *Store) CheckOutgoingAccess(ctx context.Context, view OutgoingAccess) error {
	revision, err := s.Revision(ctx)
	if err != nil || revision != view.Revision || view.lease == nil {
		return ErrUnavailable
	}
	s.registrationMu.Lock()
	defer s.registrationMu.Unlock()
	if s.registrations[view.lease.instance] != view.lease {
		return ErrDenied
	}
	return nil
}
