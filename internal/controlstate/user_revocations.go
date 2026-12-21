package controlstate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
)

// UserRevocationConfig is trusted installation configuration, not network input.
// Principal keys name authenticated issuer publishers. Recipients map exact
// service identities to every issuer whose claims/sessions they can accept.
// The complete normalized configuration is durably fenced at provisioning.
type UserRevocationConfig struct {
	Principals map[string][]string
	Recipients map[string][]string
	Capacity   int
	MaxBatch   int
}

// UserRevocation and UserRevocationSnapshot are storage-domain values, not wire
// definitions. An HTTP adapter must use the SDK codec and independently enforce
// mTLS/grant/policy, byte bounds, request binding and freshness before replying.
type UserRevocation struct {
	Kind, Issuer, Value string
	RecipientService    string // required assertion audience for jti; empty for issuer-wide sid/key
	ExpiresAt           time.Time
}

type UserRevocationSnapshot struct {
	Epoch        [32]byte
	Revision     uint64 // global control boundary; unrelated events never imply a gap
	RequiresFull bool
	ObservedAt   time.Time
	ValidUntil   time.Time // zero for RequiresFull; no authority to extend freshness
	Items        []UserRevocation
}

// UserRevocationQuery is trusted adapter input. nil After requests a Full.
// ServiceID MUST come from a currently authorized service identity, not query data.
type UserRevocationQuery struct {
	ServiceID string
	After     *uint64
	Epoch     [32]byte
}

const userRevocationAction = "user_revoked"
const maxUserRevocationSecond = int64(9223372036)
const userRevocationSchema = `
CREATE TABLE user_revocation_state(id INTEGER PRIMARY KEY CHECK(id=1),config_hash BLOB NOT NULL CHECK(length(config_hash) IN (0,32)),clock_ns INTEGER NOT NULL CHECK(clock_ns>=0)) STRICT;
CREATE TABLE user_revocations(kind TEXT NOT NULL CHECK(kind IN ('sid','jti','issuer_key')),issuer TEXT NOT NULL CHECK(length(CAST(issuer AS BLOB)) BETWEEN 1 AND 2048),value TEXT NOT NULL CHECK(length(CAST(value AS BLOB)) BETWEEN 1 AND 256),expires_sec INTEGER NOT NULL CHECK(expires_sec BETWEEN 1 AND 9223372036),revision TEXT NOT NULL,recipient TEXT NOT NULL CHECK(length(recipient)<=64),PRIMARY KEY(kind,issuer,value)) STRICT;
CREATE INDEX user_revocations_expiry ON user_revocations(expires_sec);
CREATE INDEX user_revocations_issuer ON user_revocations(issuer,kind,value);
`

// CheckDelegatedUser applies the current issuer-scoped revocations to an
// independently verified delegation assertion at the gateway.
func (s *Store) CheckDelegatedUser(ctx context.Context, id delegation.Identity) (time.Time, error) {
	cfg := s.config.UserRevocations
	if cfg == nil || !slices.Contains(cfg.Recipients[id.Target], id.Issuer) {
		return time.Time{}, ErrDenied
	}
	snapshot, err := s.UserRevocations(ctx, UserRevocationQuery{ServiceID: id.Target, Epoch: s.config.Epoch})
	if err != nil {
		return time.Time{}, err
	}
	if snapshot.RequiresFull {
		return time.Time{}, ErrUnavailable
	}
	for _, entry := range snapshot.Items {
		if entry.Issuer == id.Issuer && (entry.Kind == "sid" && entry.Value == id.SessionID ||
			entry.Kind == "jti" && entry.Value == id.TokenID || entry.Kind == "issuer_key" && entry.Value == id.KeyID) {
			return time.Time{}, ErrDenied
		}
	}
	until := snapshot.ValidUntil
	if id.ExpiresAt.Before(until) {
		until = id.ExpiresAt
	}
	if ctx.Err() != nil || !time.Now().Before(until) {
		return time.Time{}, ErrUnavailable
	}
	return until, nil
}

func normalizeUserRevocations(c Config) (Config, error) {
	if c.UserRevocations == nil {
		return c, nil
	}
	original := c.UserRevocations
	if original.Capacity < 1 || original.Capacity > 1000000 || original.MaxBatch < 1 || original.MaxBatch > 4096 || original.MaxBatch > original.Capacity || len(original.Principals) < 1 || len(original.Principals) > 256 || len(original.Recipients) < 1 || len(original.Recipients) > 256 {
		return Config{}, ErrConfig
	}
	result := &UserRevocationConfig{Capacity: original.Capacity, MaxBatch: original.MaxBatch}
	total := 0
	clone := func(src map[string][]string, recipient bool) (map[string][]string, error) {
		out := make(map[string][]string, len(src))
		for id, issuers := range src {
			if !clean(id, 256) || len(issuers) < 1 || len(issuers) > 32 {
				return nil, ErrConfig
			}
			if recipient {
				if _, ok := c.Services[id]; !ok || !identifier(id, 64) {
					return nil, ErrConfig
				}
			}
			list := slices.Clone(issuers)
			slices.Sort(list)
			if len(slices.Compact(slices.Clone(list))) != len(list) {
				return nil, ErrConfig
			}
			for _, issuer := range list {
				if !clean(issuer, 2048) {
					return nil, ErrConfig
				}
				total += len(id) + len(issuer)
				if total > maxSecurityDocument {
					return nil, ErrConfig
				}
			}
			out[id] = list
		}
		return out, nil
	}
	var err error
	result.Principals, err = clone(original.Principals, false)
	if err != nil {
		return Config{}, err
	}
	result.Recipients, err = clone(original.Recipients, true)
	if err != nil {
		return Config{}, err
	}
	// Every accepted issuer must have an explicitly authorized publisher.
	for _, issuers := range result.Recipients {
		for _, issuer := range issuers {
			found := false
			for _, published := range result.Principals {
				if slices.Contains(published, issuer) {
					found = true
					break
				}
			}
			if !found {
				return Config{}, ErrConfig
			}
		}
	}
	c.UserRevocations = result
	return c, nil
}

func userRevocationHash(c *UserRevocationConfig) []byte {
	if c == nil {
		return []byte{}
	}
	encoded, _ := json.Marshal(c)
	digest := sha256.Sum256(encoded)
	return digest[:]
}

func (s *Store) userRevocationState(ctx context.Context, q queryer, now time.Time) error {
	var digest []byte
	var watermark int64
	var length int
	if s.version < 5 || q.QueryRowContext(ctx, "SELECT CASE WHEN length(config_hash) IN (0,32) THEN config_hash ELSE NULL END,clock_ns,length(config_hash) FROM user_revocation_state WHERE id=1").Scan(&digest, &watermark, &length) != nil || length != len(s.userConfigHash) || string(digest) != string(s.userConfigHash) || watermark < 0 || now.Unix() <= 0 || now.Unix() > maxUserRevocationSecond || now.UnixNano() < watermark {
		return ErrUnavailable
	}
	return nil
}

// RevokeUser requires a principal derived from authenticated state, checked by
// the network adapter on EVERY call including committed retries. Its configured
// issuer scope is enforced here before deduplication. No identity comes from a
// request body. Expiry must cover all affected claims/sessions plus skew; this
// trusted ingestion API cannot infer that retention from the revoked identifier.
// The mutation, monotonic retention, cursor, operation and safe audit are atomic.
func (s *Store) RevokeUser(ctx context.Context, c Change, item UserRevocation) (uint64, error) {
	cfg := s.config.UserRevocations
	if cfg == nil || !slices.Contains(cfg.Principals[c.Actor], item.Issuer) {
		return 0, ErrDenied
	}
	if !validUserRevocation(item) || item.Kind == "jti" && !slices.Contains(cfg.Recipients[item.RecipientService], item.Issuer) {
		return 0, ErrConfig
	}
	item.ExpiresAt = item.ExpiresAt.UTC()
	request := struct {
		Action string
		Change Change
		Item   UserRevocation
	}{userRevocationAction, c, item}
	data, _, err := s.securityMutationGuarded(ctx, c, userRevocationAction, request,
		func(tx *sql.Tx, now time.Time) error { return s.userRevocationState(ctx, tx, now) },
		func(tx *sql.Tx, next uint64, now time.Time) ([]byte, Target, error) {
			return s.applyUserRevocation(ctx, tx, next, now, item)
		})
	if err != nil {
		return 0, err
	}
	var result struct {
		Revision uint64 `json:"revision,string"`
	}
	if json.Unmarshal(data, &result) != nil || result.Revision == 0 {
		return 0, ErrUnavailable
	}
	return result.Revision, nil
}

// applyUserRevocation runs only for a new operation in its owning transaction.
func (s *Store) applyUserRevocation(ctx context.Context, tx *sql.Tx, next uint64, now time.Time, item UserRevocation) ([]byte, Target, error) {
	cfg := s.config.UserRevocations
	if !item.ExpiresAt.After(now) {
		return nil, Target{}, ErrConfig
	}
	// Cleanup work is bounded independently from the number of expired rows.
	if _, err := tx.ExecContext(ctx, "DELETE FROM user_revocations WHERE rowid IN (SELECT rowid FROM user_revocations WHERE expires_sec<=? LIMIT 4096)", now.Unix()); err != nil {
		return nil, Target{}, ErrUnavailable
	}
	var count int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM user_revocations").Scan(&count) != nil {
		return nil, Target{}, ErrUnavailable
	}
	var old int64
	var oldRecipient, oldRevision string
	err := tx.QueryRowContext(ctx, "SELECT expires_sec,CASE WHEN length(recipient)<=64 THEN recipient ELSE NULL END,CASE WHEN length(revision)<=20 THEN revision ELSE NULL END FROM user_revocations WHERE kind=? AND issuer=? AND value=?", item.Kind, item.Issuer, item.Value).Scan(&old, &oldRecipient, &oldRevision)
	if err == nil {
		previous, parseErr := strconv.ParseUint(oldRevision, 10, 64)
		if parseErr != nil || previous == 0 || previous >= next || strconv.FormatUint(previous, 10) != oldRevision {
			return nil, Target{}, ErrUnavailable
		}
		if oldRecipient != item.RecipientService {
			return nil, Target{}, ErrConflict
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, Target{}, ErrUnavailable
	}
	if errors.Is(err, sql.ErrNoRows) && count >= cfg.Capacity {
		return nil, Target{}, ErrUnavailable
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO user_revocations VALUES(?,?,?,?,?,?) ON CONFLICT(kind,issuer,value) DO UPDATE SET expires_sec=max(expires_sec,excluded.expires_sec),revision=excluded.revision`, item.Kind, item.Issuer, item.Value, item.ExpiresAt.Unix(), strconv.FormatUint(next, 10), item.RecipientService); err != nil {
		return nil, Target{}, ErrUnavailable
	}
	if _, err := tx.ExecContext(ctx, "UPDATE user_revocation_state SET clock_ns=? WHERE id=1", now.UnixNano()); err != nil {
		return nil, Target{}, ErrUnavailable
	}
	encoded, err := json.Marshal(struct {
		Revision uint64 `json:"revision,string"`
	}{next})
	return encoded, Target{}, err
}

func validUserRevocation(e UserRevocation) bool {
	return ((e.Kind == "sid" || e.Kind == "issuer_key") && e.RecipientService == "" || e.Kind == "jti" && identifier(e.RecipientService, 64)) && clean(e.Issuer, 2048) && clean(e.Value, 256) && e.ExpiresAt.Unix() > 0 && e.ExpiresAt.Unix() <= maxUserRevocationSecond && e.ExpiresAt.Equal(e.ExpiresAt.Truncate(time.Second))
}

// UserRevocations reads one complete recipient-filtered Full/Delta from the
// authoritative local control transaction. Nothing is cached or paged. Current
// control revision is a valid boundary even when other recipients advanced it.
// No TTL eviction of live entries, truncated success or implicit filter reset is
// permitted. This does not authenticate callers or monitor upstream publishers.
func (s *Store) UserRevocations(ctx context.Context, query UserRevocationQuery) (UserRevocationSnapshot, error) {
	cfg := s.config.UserRevocations
	if cfg == nil || !identifier(query.ServiceID, 64) || len(cfg.Recipients[query.ServiceID]) == 0 {
		return UserRevocationSnapshot{}, ErrDenied
	}
	conn, err := s.connection(ctx)
	if err != nil {
		return UserRevocationSnapshot{}, err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return UserRevocationSnapshot{}, ErrUnavailable
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	revision, err := s.metadata(ctx, tx)
	if err != nil {
		return UserRevocationSnapshot{}, err
	}
	if err := s.userRevocationState(ctx, tx, now); err != nil {
		return UserRevocationSnapshot{}, err
	}
	snapshot := UserRevocationSnapshot{Epoch: s.config.Epoch, Revision: revision, ObservedAt: now.Truncate(time.Second), Items: []UserRevocation{}}
	if query.After != nil && (query.Epoch != s.config.Epoch || *query.After > revision) {
		snapshot.RequiresFull = true
	} else {
		after := uint64(0)
		if query.After != nil {
			after = *query.After
		}
		cursor := strconv.FormatUint(after, 10)
		// Issuers are a copied, immutable allowlist (at most32); placeholders only.
		sqlText := `SELECT CASE WHEN length(kind)<=10 THEN kind ELSE NULL END,CASE WHEN length(CAST(issuer AS BLOB))<=2048 THEN issuer ELSE NULL END,CASE WHEN length(CAST(value AS BLOB))<=256 THEN value ELSE NULL END,expires_sec,CASE WHEN length(revision)<=20 THEN revision ELSE NULL END,CASE WHEN length(recipient)<=64 THEN recipient ELSE NULL END FROM user_revocations WHERE expires_sec>? AND (recipient='' OR recipient=?)`
		args := []any{now.Unix(), query.ServiceID}
		if query.After != nil {
			sqlText += " AND (length(revision)>? OR (length(revision)=? AND revision>?))"
			args = append(args, len(cursor), len(cursor), cursor)
		}
		sqlText += " AND issuer IN ("
		for i, issuer := range cfg.Recipients[query.ServiceID] {
			if i > 0 {
				sqlText += ","
			}
			sqlText += "?"
			args = append(args, issuer)
		}
		sqlText += ") ORDER BY issuer,kind,value LIMIT ?"
		args = append(args, cfg.MaxBatch+1)
		rows, err := tx.QueryContext(ctx, sqlText, args...)
		if err != nil {
			return UserRevocationSnapshot{}, ErrUnavailable
		}
		for rows.Next() {
			var item UserRevocation
			var expiry int64
			var stamp string
			if rows.Scan(&item.Kind, &item.Issuer, &item.Value, &expiry, &stamp, &item.RecipientService) != nil {
				rows.Close()
				return UserRevocationSnapshot{}, ErrUnavailable
			}
			item.ExpiresAt = time.Unix(expiry, 0).UTC()
			rev, err := strconv.ParseUint(stamp, 10, 64)
			if err != nil || rev == 0 || rev > revision || strconv.FormatUint(rev, 10) != stamp || !validUserRevocation(item) || !item.ExpiresAt.After(now) || len(snapshot.Items) >= cfg.MaxBatch {
				rows.Close()
				return UserRevocationSnapshot{}, ErrUnavailable
			}
			snapshot.Items = append(snapshot.Items, item)
		}
		readErr := rows.Err()
		closeErr := rows.Close()
		if readErr != nil || closeErr != nil {
			return UserRevocationSnapshot{}, ErrUnavailable
		}
		snapshot.ValidUntil = snapshot.ObservedAt.Add(30 * time.Second)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE user_revocation_state SET clock_ns=? WHERE id=1", now.UnixNano()); err != nil {
		return UserRevocationSnapshot{}, ErrUnavailable
	}
	if err := s.checkFiles(); err != nil {
		return UserRevocationSnapshot{}, err
	}
	if ctx.Err() != nil || !snapshot.RequiresFull && !time.Now().Before(snapshot.ValidUntil) {
		return UserRevocationSnapshot{}, ErrUnavailable
	}
	if tx.Commit() != nil {
		return UserRevocationSnapshot{}, ErrUnavailable
	}
	if err := s.checkFiles(); err != nil {
		return UserRevocationSnapshot{}, err
	}
	finished := time.Now().UTC()
	if finished.Before(now) || !snapshot.RequiresFull && !finished.Before(snapshot.ValidUntil) {
		return UserRevocationSnapshot{}, ErrUnavailable
	}
	return snapshot, nil
}
