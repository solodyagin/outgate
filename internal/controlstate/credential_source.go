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
)

// CredentialRevocationConfig is trusted provisioning input, never request data.
// Each recipient includes itself and every peer/signing owner required by policy.
// The complete normalized config is durably fenced. Nil disables this source.
type CredentialRevocationConfig struct {
	Recipients         map[string][]string
	Capacity, MaxBatch int
}

// CredentialRevocationSnapshot is a storage projection, not a wire document.
// An adapter must independently check current mTLS/grant/policy and use the SDK
// codec to enforce serialized byte bounds before responding. No raw secrets occur.
type CredentialRevocationSnapshot struct {
	Epoch                  [32]byte
	Cursor                 uint64 // dedicated credential sequence, not control revision/user cursor
	RequiresFull           bool
	ObservedAt, ValidUntil time.Time
	Items                  []Target
}
type CredentialRevocationQuery struct {
	ServiceID string  // currently authorized recipient, not a request selector
	After     *uint64 // nil requests Full
	Epoch     [32]byte
}

const credentialSourceSchema = `
CREATE TABLE credential_source_state(id INTEGER PRIMARY KEY CHECK(id=1),config_hash BLOB NOT NULL CHECK(length(CAST(config_hash AS BLOB)) IN (0,32)),cursor TEXT NOT NULL CHECK(length(CAST(cursor AS BLOB)) BETWEEN 1 AND 20 AND cursor NOT GLOB '*[^0-9]*' AND instr(cursor,char(0))=0 AND (cursor='0' OR substr(cursor,1,1)<>'0')),clock_ns INTEGER NOT NULL CHECK(clock_ns>=0)) STRICT;
CREATE TABLE credential_revocation_feed(kind TEXT NOT NULL,service_id TEXT NOT NULL,value TEXT NOT NULL,cursor TEXT NOT NULL UNIQUE CHECK(length(CAST(cursor AS BLOB)) BETWEEN 1 AND 20 AND cursor NOT GLOB '*[^0-9]*' AND instr(cursor,char(0))=0 AND substr(cursor,1,1)<>'0'),PRIMARY KEY(kind,service_id,value),FOREIGN KEY(kind,service_id,value) REFERENCES credential_revocations(kind,service_id,value)) STRICT;
CREATE INDEX credential_feed_cursor ON credential_revocation_feed(length(CAST(cursor AS BLOB)),cursor);
CREATE INDEX credential_feed_service ON credential_revocation_feed(service_id,length(CAST(cursor AS BLOB)),cursor);
CREATE TABLE credential_recipient_floors(service_id TEXT PRIMARY KEY CHECK(length(CAST(service_id AS BLOB)) BETWEEN 1 AND 64),cursor TEXT NOT NULL CHECK(length(CAST(cursor AS BLOB)) BETWEEN 1 AND 20 AND cursor NOT GLOB '*[^0-9]*' AND instr(cursor,char(0))=0 AND (cursor='0' OR substr(cursor,1,1)<>'0'))) STRICT;
`

func normalizeCredentialRevocations(c Config) (Config, error) {
	if c.CredentialRevocations == nil {
		return c, nil
	}
	in := c.CredentialRevocations
	if in.Capacity < 1 || in.Capacity > 1000000 || in.MaxBatch < 1 || in.MaxBatch > 4096 || in.MaxBatch > in.Capacity || len(in.Recipients) < 1 || len(in.Recipients) > 256 {
		return Config{}, ErrConfig
	}
	out := &CredentialRevocationConfig{Capacity: in.Capacity, MaxBatch: in.MaxBatch, Recipients: make(map[string][]string, len(in.Recipients))}
	total := 0
	for recipient, owners := range in.Recipients {
		if !identifier(recipient, 64) || len(owners) < 1 || len(owners) > 64 {
			return Config{}, ErrConfig
		}
		if _, ok := c.Services[recipient]; !ok {
			return Config{}, ErrConfig
		}
		copied := slices.Clone(owners)
		slices.Sort(copied)
		if len(slices.Compact(slices.Clone(copied))) != len(copied) || !slices.Contains(copied, recipient) {
			return Config{}, ErrConfig
		}
		total += len(recipient)
		for _, owner := range copied {
			if !identifier(owner, 64) {
				return Config{}, ErrConfig
			}
			total += len(owner)
			if total > maxSecurityDocument {
				return Config{}, ErrConfig
			}
		}
		out.Recipients[recipient] = copied
	}
	c.CredentialRevocations = out
	return c, nil
}
func credentialConfigHash(c *CredentialRevocationConfig) []byte {
	if c == nil {
		return []byte{}
	}
	raw, _ := json.Marshal(c)
	digest := sha256.Sum256(raw)
	return digest[:]
}
func provisionCredentialSource(ctx context.Context, tx *sql.Tx, c *CredentialRevocationConfig) error {
	if _, err := tx.ExecContext(ctx, "INSERT INTO credential_source_state VALUES(1,?,'0',0)", credentialConfigHash(c)); err != nil {
		return ErrUnavailable
	}
	if c != nil {
		for recipient := range c.Recipients {
			if _, err := tx.ExecContext(ctx, "INSERT INTO credential_recipient_floors VALUES(?,'0')", recipient); err != nil {
				return ErrUnavailable
			}
		}
	}
	return nil
}
func credentialCursor(raw string) (uint64, error) {
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != raw {
		return 0, ErrUnavailable
	}
	return n, nil
}

// Check bounded cursor/coverage before exposing any positive snapshot. Foreign
// keys and one feed key per tombstone ensure no successful partial projection.
func (s *Store) credentialSourceState(ctx context.Context, q queryer, now time.Time) (uint64, error) {
	var digest []byte
	var raw string
	var watermark int64
	var digestLength int
	if s.version < 6 || q.QueryRowContext(ctx, "SELECT CASE WHEN length(CAST(config_hash AS BLOB)) IN (0,32) THEN config_hash ELSE NULL END,CASE WHEN length(CAST(cursor AS BLOB))<=20 THEN cursor ELSE NULL END,clock_ns,length(CAST(config_hash AS BLOB)) FROM credential_source_state WHERE id=1").Scan(&digest, &raw, &watermark, &digestLength) != nil || digestLength != len(s.credentialConfigHash) || string(digest) != string(s.credentialConfigHash) || watermark < 0 || now.Unix() <= 0 || now.Unix() > maxUserRevocationSecond || now.UnixNano() < watermark {
		return 0, ErrUnavailable
	}
	cursor, err := credentialCursor(raw)
	if err != nil {
		return 0, err
	}
	cfg := s.config.CredentialRevocations
	var feedCount, floorCount int
	limit := 1
	if cfg != nil {
		limit = cfg.Capacity + 1
	}
	if q.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM credential_revocation_feed LIMIT ?)", limit).Scan(&feedCount) != nil || q.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM credential_recipient_floors LIMIT 257)").Scan(&floorCount) != nil {
		return 0, ErrUnavailable
	}
	if cfg == nil {
		if cursor != 0 || feedCount != 0 || floorCount != 0 {
			return 0, ErrUnavailable
		}
		return 0, nil
	}
	var count int
	if q.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM credential_revocations LIMIT ?)", limit).Scan(&count) != nil || count > cfg.Capacity || feedCount != count || floorCount != len(cfg.Recipients) {
		return 0, ErrUnavailable
	}
	// Validate all sequence labels in SQL before applying a delta predicate. A
	// corrupt old label must not disappear behind WHERE cursor > requested.
	var malformed int
	err = q.QueryRowContext(ctx, `SELECT 1 FROM credential_revocation_feed WHERE length(CAST(cursor AS BLOB)) NOT BETWEEN 1 AND 20 OR cursor GLOB '*[^0-9]*' OR substr(cursor,1,1)='0' OR instr(cursor,char(0))<>0 LIMIT 1`).Scan(&malformed)
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, ErrUnavailable
	}
	if feedCount > 0 {
		var maximum string
		if q.QueryRowContext(ctx, "SELECT CASE WHEN length(CAST(cursor AS BLOB))<=20 THEN cursor ELSE NULL END FROM credential_revocation_feed ORDER BY length(CAST(cursor AS BLOB)) DESC,cursor DESC LIMIT 1").Scan(&maximum) != nil {
			return 0, ErrUnavailable
		}
		max, err := credentialCursor(maximum)
		if err != nil || max == 0 || max > cursor {
			return 0, ErrUnavailable
		}
	}
	var missing int
	err = q.QueryRowContext(ctx, `SELECT 1 FROM credential_revocations c LEFT JOIN credential_revocation_feed f ON c.kind=f.kind AND c.service_id=f.service_id AND c.value=f.value WHERE f.kind IS NULL LIMIT 1`).Scan(&missing)
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, ErrUnavailable
	}
	return cursor, nil
}
func (s *Store) credentialFloor(ctx context.Context, q queryer, recipient string, cursor uint64) (uint64, error) {
	var raw string
	if q.QueryRowContext(ctx, "SELECT CASE WHEN length(CAST(cursor AS BLOB))<=20 THEN cursor ELSE NULL END FROM credential_recipient_floors WHERE service_id=?", recipient).Scan(&raw) != nil {
		return 0, ErrUnavailable
	}
	floor, err := credentialCursor(raw)
	if err != nil || floor > cursor {
		return 0, ErrUnavailable
	}
	return floor, nil
}
func canonicalCredentialTarget(t Target) bool {
	if !t.valid() {
		return false
	}
	if t.Kind != "certificate_serial" {
		return true
	}
	if t.Value[0] == '0' {
		return false
	}
	for _, c := range t.Value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func credentialContextValid(ctx context.Context, until time.Time) bool {
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(until) {
		return false
	}
	deadline, ok := ctx.Deadline()
	return !ok || time.Now().Before(deadline)
}

// CredentialRevocations returns one atomic filtered Full/Delta/gap projection.
// It authenticates neither caller nor upstream policy. Permanent tombstones are
// never expired, evicted or deleted. Runtime must not serve an incomplete filter.
func (s *Store) CredentialRevocations(ctx context.Context, query CredentialRevocationQuery) (CredentialRevocationSnapshot, error) {
	cfg := s.config.CredentialRevocations
	if cfg == nil || !identifier(query.ServiceID, 64) || len(cfg.Recipients[query.ServiceID]) == 0 {
		return CredentialRevocationSnapshot{}, ErrDenied
	}
	if ctx == nil {
		return CredentialRevocationSnapshot{}, ErrConfig
	}
	if !credentialContextValid(ctx, time.Now().Add(5*time.Second)) {
		return CredentialRevocationSnapshot{}, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := s.connection(ctx)
	if err != nil {
		return CredentialRevocationSnapshot{}, err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return CredentialRevocationSnapshot{}, ErrUnavailable
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	if _, err := s.metadata(ctx, tx); err != nil {
		return CredentialRevocationSnapshot{}, err
	}
	if _, err := s.readAccess(ctx, tx); err != nil {
		return CredentialRevocationSnapshot{}, err
	}
	cursor, err := s.credentialSourceState(ctx, tx, now)
	if err != nil {
		return CredentialRevocationSnapshot{}, err
	}
	floor, err := s.credentialFloor(ctx, tx, query.ServiceID, cursor)
	if err != nil {
		return CredentialRevocationSnapshot{}, err
	}
	snapshot := CredentialRevocationSnapshot{Epoch: s.config.Epoch, Cursor: cursor, ObservedAt: now.Truncate(time.Second), Items: []Target{}}
	bound := snapshot.ObservedAt.Add(5 * time.Second)
	if maximum := time.Unix(maxUserRevocationSecond, 0).UTC(); maximum.Before(bound) {
		bound = maximum
	}
	if query.After != nil && (query.Epoch != s.config.Epoch || *query.After > cursor || *query.After < floor) {
		snapshot.RequiresFull = true
	} else {
		sqlText := `SELECT CASE WHEN length(CAST(f.kind AS BLOB))<=20 THEN f.kind ELSE NULL END,CASE WHEN length(CAST(f.service_id AS BLOB))<=64 THEN f.service_id ELSE NULL END,CASE WHEN length(CAST(f.value AS BLOB))<=256 THEN f.value ELSE NULL END,CASE WHEN length(CAST(f.cursor AS BLOB))<=20 THEN f.cursor ELSE NULL END FROM credential_revocation_feed f JOIN credential_revocations c ON f.kind=c.kind AND f.service_id=c.service_id AND f.value=c.value WHERE f.service_id IN (`
		args := []any{}
		for n, owner := range cfg.Recipients[query.ServiceID] {
			if n > 0 {
				sqlText += ","
			}
			sqlText += "?"
			args = append(args, owner)
		}
		sqlText += ")"
		if query.After != nil {
			raw := strconv.FormatUint(*query.After, 10)
			sqlText += " AND (length(CAST(f.cursor AS BLOB))>? OR (length(CAST(f.cursor AS BLOB))=? AND f.cursor>?))"
			args = append(args, len(raw), len(raw), raw)
		}
		sqlText += " ORDER BY f.kind,f.service_id,f.value LIMIT ?"
		args = append(args, cfg.MaxBatch+1)
		rows, err := tx.QueryContext(ctx, sqlText, args...)
		if err != nil {
			return CredentialRevocationSnapshot{}, ErrUnavailable
		}
		for rows.Next() {
			var target Target
			var raw string
			if rows.Scan(&target.Kind, &target.ServiceID, &target.Value, &raw) != nil {
				rows.Close()
				return CredentialRevocationSnapshot{}, ErrUnavailable
			}
			sequence, err := credentialCursor(raw)
			if err != nil || sequence == 0 || sequence > cursor || !canonicalCredentialTarget(target) || len(snapshot.Items) >= cfg.MaxBatch {
				rows.Close()
				return CredentialRevocationSnapshot{}, ErrUnavailable
			}
			snapshot.Items = append(snapshot.Items, target)
		}
		rowErr := rows.Err()
		closeErr := rows.Close()
		if rowErr != nil || closeErr != nil {
			return CredentialRevocationSnapshot{}, ErrUnavailable
		}
		snapshot.ValidUntil = bound
	}
	if _, err := tx.ExecContext(ctx, "UPDATE credential_source_state SET clock_ns=max(clock_ns,?) WHERE id=1", now.UnixNano()); err != nil {
		return CredentialRevocationSnapshot{}, ErrUnavailable
	}
	if s.checkFiles() != nil || !credentialContextValid(ctx, bound) {
		return CredentialRevocationSnapshot{}, ErrUnavailable
	}
	if tx.Commit() != nil || s.checkFiles() != nil || !credentialContextValid(ctx, bound) {
		return CredentialRevocationSnapshot{}, ErrUnavailable
	}
	return snapshot, nil
}

// nextCredentialCursor runs in the same revocation/audit/CAS transaction. No sequence
// advancement occurs for committed operation retries or unrelated mutations.
func (s *Store) nextCredentialCursor(ctx context.Context, tx *sql.Tx, cursor uint64) (string, error) {
	if s.config.CredentialRevocations == nil {
		return "", nil
	}
	if cursor == ^uint64(0) {
		return "", ErrUnavailable
	}
	var count int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM credential_revocations LIMIT ?)", s.config.CredentialRevocations.Capacity+1).Scan(&count) != nil || count >= s.config.CredentialRevocations.Capacity {
		return "", ErrUnavailable
	}
	return strconv.FormatUint(cursor+1, 10), nil
}
func (s *Store) recordCredentialSource(ctx context.Context, tx *sql.Tx, target Target, next string, now time.Time) error {
	if next == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO credential_revocation_feed VALUES(?,?,?,?)", target.Kind, target.ServiceID, target.Value, next); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.ExecContext(ctx, "UPDATE credential_source_state SET cursor=?,clock_ns=max(clock_ns,?) WHERE id=1", next, now.UnixNano()); err != nil {
		return ErrUnavailable
	}
	return nil
}

// A source filter may be a conservative superset of policy. Policy expansion
// outside it is denied before publication; cached snapshots cannot cover a peer
// that was never included. Other trusted signing owners remain explicit config.
func (s *Store) credentialAccessCovered(snapshot AccessSnapshot) bool {
	cfg := s.config.CredentialRevocations
	if cfg == nil {
		return true
	}
	covered := func(recipient, owner string) bool {
		owners, configured := cfg.Recipients[recipient]
		return !configured || slices.Contains(owners, owner)
	}
	for _, policy := range snapshot.Policies {
		if !covered(policy.Target, policy.Caller) || !covered(policy.Caller, policy.Target) {
			return false
		}
	}
	for _, rule := range snapshot.InternalOnly {
		for _, caller := range rule.Callers {
			if !covered(rule.Target, caller) || !covered(caller, rule.Target) {
				return false
			}
		}
	}
	return true
}
