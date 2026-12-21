package controlstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

const issuerMetadataSchema = `
CREATE TABLE issuer_metadata(
	id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version=1),
	epoch BLOB NOT NULL CHECK(length(epoch)=32), scope BLOB NOT NULL CHECK(length(scope)=32)
) STRICT;
CREATE TABLE issuer_checkpoints(
	issuer TEXT PRIMARY KEY, evidence BLOB NOT NULL CHECK(length(evidence)>0 AND length(evidence)<=65536),
	accepted_at INTEGER NOT NULL CHECK(accepted_at>0)
) STRICT;
`

// IssuerMetadataConfig binds exact issuer IDs to operator-controlled metadata
// files. A separate checkpoint database remembers accepted state across restarts.
type IssuerMetadataConfig struct {
	Path  string
	Epoch [32]byte
	Files map[string]string
}

type issuerMetadataInput struct {
	path    string
	profile IssuerPublicationProfile
}

type issuerMetadataPlan struct {
	path   string
	epoch  [32]byte
	scope  [32]byte
	inputs map[string]issuerMetadataInput
}

func planIssuerMetadata(c IssuerMetadataConfig, profiles map[string]IssuerPublicationProfile) (issuerMetadataPlan, error) {
	if c.Path == "" || c.Epoch == ([32]byte{}) || len(c.Files) < 1 || len(c.Files) > 32 || len(c.Files) != len(profiles) {
		return issuerMetadataPlan{}, ErrConfig
	}
	path, err := filepath.Abs(c.Path)
	if err != nil || strings.HasPrefix(filepath.ToSlash(path), "//") {
		return issuerMetadataPlan{}, ErrConfig
	}
	plan := issuerMetadataPlan{path: path, epoch: c.Epoch, inputs: make(map[string]issuerMetadataInput, len(c.Files))}
	scope := make(map[string][32]byte, len(c.Files))
	paths := map[string]bool{path: true, path + "-wal": true, path + "-shm": true, path + ".owner": true, path + "-journal": true}
	for issuer, name := range c.Files {
		p, ok := profiles[issuer]
		input, err := filepath.Abs(name)
		if !ok || !clean(issuer, 2048) || p.Epoch == ([32]byte{}) || p.MinimumRevision == 0 ||
			p.MaxRetiredKeys < 1 || p.MaxRetiredKeys > 1024 || name == "" || err != nil || paths[input] {
			return issuerMetadataPlan{}, ErrConfig
		}
		paths[input] = true
		plan.inputs[issuer] = issuerMetadataInput{path: input, profile: IssuerPublicationProfile{
			Epoch: p.Epoch, MinimumRevision: p.MinimumRevision, MaxRetiredKeys: p.MaxRetiredKeys,
		}}
		scope[issuer] = p.Epoch
	}
	data, _ := json.Marshal(scope)
	plan.scope = sha256.Sum256(data)
	return plan, nil
}

// InitializeIssuerMetadata explicitly provisions empty checkpoints. It never
// creates issuer evidence, overwrites a checkpoint or repairs a partial setup.
func InitializeIssuerMetadata(ctx context.Context, c IssuerMetadataConfig, profiles map[string]IssuerPublicationProfile) error {
	plan, err := planIssuerMetadata(c, profiles)
	if err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".owner"} {
		if _, err := os.Lstat(plan.path + suffix); !errors.Is(err, os.ErrNotExist) {
			return ErrUnavailable
		}
	}
	owner, err := acquireOwner(plan.path+".owner", true)
	if err != nil {
		return err
	}
	defer owner.Close()
	file, err := os.OpenFile(plan.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil || file.Close() != nil {
		return ErrUnavailable
	}
	db := openDB(plan.path)
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer conn.Close()
	var mode string
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" || durable(ctx, conn) != nil {
		return ErrUnavailable
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, issuerMetadataSchema); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO issuer_metadata VALUES(1,1,?,?)", plan.epoch[:], plan.scope[:]); err != nil || tx.Commit() != nil {
		return ErrUnavailable
	}
	return nil
}

// IssuerMetadataSource reads fresh issuer attestations and durably commits the
// continuity checkpoint before releasing evidence to the publication authority.
type IssuerMetadataSource struct {
	mu       sync.RWMutex
	plan     issuerMetadataPlan
	files    [3]os.FileInfo
	db       *sql.DB
	owner    *os.File
	closed   bool
	closeErr error
}

// OpenIssuerMetadataSource requires a previously provisioned checkpoint and an
// independently configured epoch and issuer scope. It starts no writer or worker.
func OpenIssuerMetadataSource(ctx context.Context, c IssuerMetadataConfig, profiles map[string]IssuerPublicationProfile) (*IssuerMetadataSource, error) {
	plan, err := planIssuerMetadata(c, profiles)
	if err != nil {
		return nil, err
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	owner, err := acquireOwner(plan.path+".owner", false)
	if err != nil {
		return nil, err
	}
	s := &IssuerMetadataSource{plan: plan, owner: owner}
	for i, path := range s.paths() {
		s.files[i], err = fileInfo(path)
		if err != nil {
			_ = owner.Close()
			return nil, ErrUnavailable
		}
	}
	s.db = openDB(plan.path)
	conn, err := s.db.Conn(ctx)
	if err == nil {
		var ok string
		if conn.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&ok) != nil || ok != "ok" ||
			durable(ctx, conn) != nil || s.checkMetadata(ctx, conn) != nil || !s.filesMatch() {
			err = ErrUnavailable
		}
		if err == nil {
			rows, queryErr := conn.QueryContext(ctx, "SELECT issuer,evidence,accepted_at FROM issuer_checkpoints LIMIT 0")
			err = queryErr
			if queryErr == nil {
				err = rows.Close()
			}
		}
		_ = conn.Close()
	}
	if err != nil {
		_ = s.Close()
		return nil, ErrUnavailable
	}
	return s, nil
}

func (s *IssuerMetadataSource) paths() [3]string {
	return [3]string{s.plan.path, s.plan.path + "-wal", s.plan.path + ".owner"}
}

func (s *IssuerMetadataSource) filesMatch() bool {
	for i, path := range s.paths() {
		info, err := fileInfo(path)
		if err != nil || !os.SameFile(info, s.files[i]) {
			return false
		}
	}
	return true
}

func (s *IssuerMetadataSource) checkMetadata(ctx context.Context, q queryer) error {
	var version int
	var epoch, scope []byte
	if q.QueryRowContext(ctx, `SELECT version,CASE WHEN length(epoch)=32 THEN epoch END,
		CASE WHEN length(scope)=32 THEN scope END FROM issuer_metadata WHERE id=1`).Scan(&version, &epoch, &scope) != nil ||
		version != 1 || !bytes.Equal(epoch, s.plan.epoch[:]) || !bytes.Equal(scope, s.plan.scope[:]) {
		return ErrUnavailable
	}
	return nil
}

// Observe accepts only the configured issuer's file and never renews its lease.
// The issuer writer attests the observation, continuity and permanent retirement.
func (s *IssuerMetadataSource) Observe(ctx context.Context, issuer string) (IssuerPublicationEvidence, error) {
	unavailable := func() (IssuerPublicationEvidence, error) { return IssuerPublicationEvidence{}, ErrUnavailable }
	if s == nil || ctx == nil || ctx.Err() != nil {
		return unavailable()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	input, ok := s.plan.inputs[issuer]
	if !ok || s.closed || !s.filesMatch() {
		return unavailable()
	}
	data, err := readIssuerMetadataFile(input.path)
	if err != nil || ctx.Err() != nil {
		return unavailable()
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return unavailable()
	}
	defer conn.Close()
	if durable(ctx, conn) != nil || !s.filesMatch() {
		return unavailable()
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return unavailable()
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	e, ok := decodeIssuerMetadata(data, issuer, input.profile, now)
	if !ok || s.checkMetadata(ctx, tx) != nil {
		return unavailable()
	}
	var priorBytes []byte
	var previousClock int64
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN length(evidence)<=65536 THEN evidence END,
		accepted_at FROM issuer_checkpoints WHERE issuer=?`, issuer).Scan(&priorBytes, &previousClock)
	if err == nil {
		historical := input.profile
		historical.MinimumRevision = 1 // a higher current floor does not invalidate history
		prior, ok := decodeIssuerMetadata(priorBytes, issuer, historical, time.Unix(0, previousClock))
		if !ok || previousClock <= 0 || now.UnixNano() < previousClock || !issuerMetadataContinues(prior, e, now) {
			return unavailable()
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return unavailable()
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO issuer_checkpoints VALUES(?,?,?)
		ON CONFLICT(issuer) DO UPDATE SET evidence=excluded.evidence,accepted_at=excluded.accepted_at`,
		issuer, data, now.UnixNano()); err != nil ||
		!s.filesMatch() || ctx.Err() != nil || !time.Now().Before(e.ValidUntil) || tx.Commit() != nil {
		return unavailable()
	}
	finished := time.Now()
	if ctx.Err() != nil || !s.filesMatch() || finished.Before(now) || !finished.Before(e.ValidUntil) {
		return unavailable()
	}
	return e, nil
}

func (s *IssuerMetadataSource) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		s.closeErr = errors.Join(s.db.Close(), s.owner.Close())
	}
	return s.closeErr
}

func readIssuerMetadataFile(path string) ([]byte, error) {
	info, err := fileInfo(path)
	if err != nil || info.Size() <= 0 || info.Size() > v1.MaxControlBytes {
		return nil, ErrUnavailable
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(opened, info) || opened.Size() != info.Size() {
		return nil, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, v1.MaxControlBytes+1))
	current, statErr := fileInfo(path)
	if err != nil || statErr != nil || int64(len(data)) != info.Size() || !os.SameFile(info, current) ||
		current.Size() != info.Size() || !current.ModTime().Equal(info.ModTime()) {
		return nil, ErrUnavailable
	}
	return data, nil
}

type issuerMetadataDocument struct {
	Issuer             string                     `json:"issuer"`
	Epoch              string                     `json:"epoch"`
	Revision           v1.U64                     `json:"revision"`
	ObservedAt         time.Time                  `json:"observed_at"`
	ValidUntil         time.Time                  `json:"valid_until"`
	SessionsNotAfter   time.Time                  `json:"sessions_not_after"`
	AssertionsNotAfter time.Time                  `json:"assertions_not_after"`
	RetiredKeys        []issuerMetadataRetirement `json:"retired_keys"`
}

type issuerMetadataRetirement struct {
	KeyID     string    `json:"key_id"`
	RetiredAt time.Time `json:"retired_at"`
}

func exactIssuerFields(raw []byte, names ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		value, ok := fields[name]
		if !ok || bytes.Equal(value, []byte("null")) {
			return false
		}
	}
	return true
}

func decodeIssuerMetadata(data []byte, issuer string, p IssuerPublicationProfile, now time.Time) (IssuerPublicationEvidence, bool) {
	bad := func() (IssuerPublicationEvidence, bool) { return IssuerPublicationEvidence{}, false }
	if v1.ValidateControlJSON(data) != nil || !exactIssuerFields(data, "issuer", "epoch", "revision", "observed_at", "valid_until", "sessions_not_after", "assertions_not_after", "retired_keys") {
		return bad()
	}
	// Decode retirement objects individually so case aliases and extra fields
	// cannot be accepted by Go's struct field matching.
	var envelope struct {
		RetiredKeys []json.RawMessage `json:"retired_keys"`
	}
	if json.Unmarshal(data, &envelope) != nil || len(envelope.RetiredKeys) > p.MaxRetiredKeys {
		return bad()
	}
	for _, raw := range envelope.RetiredKeys {
		if !exactIssuerFields(raw, "key_id", "retired_at") {
			return bad()
		}
	}
	var doc issuerMetadataDocument
	if json.Unmarshal(data, &doc) != nil || doc.Issuer != issuer || doc.Epoch != hex.EncodeToString(p.Epoch[:]) {
		return bad()
	}
	e := IssuerPublicationEvidence{
		Epoch: p.Epoch, Revision: uint64(doc.Revision), ObservedAt: doc.ObservedAt, ValidUntil: doc.ValidUntil,
		SessionsNotAfter: doc.SessionsNotAfter, AssertionsNotAfter: doc.AssertionsNotAfter,
		RetiredKeys: make([]IssuerRetiredKey, len(doc.RetiredKeys)),
	}
	for i, key := range doc.RetiredKeys {
		e.RetiredKeys[i] = IssuerRetiredKey(key)
	}
	return normalizeIssuerEvidence(e, p, now)
}

func issuerMetadataContinues(prior, next IssuerPublicationEvidence, now time.Time) bool {
	if next.Revision < prior.Revision || next.ObservedAt.Before(prior.ObservedAt) ||
		next.ObservedAt.Equal(prior.ObservedAt) && next.ValidUntil.After(prior.ValidUntil) ||
		prior.SessionsNotAfter.After(now) && next.SessionsNotAfter.Before(prior.SessionsNotAfter) ||
		prior.AssertionsNotAfter.After(now) && next.AssertionsNotAfter.Before(prior.AssertionsNotAfter) {
		return false
	}
	if next.Revision == prior.Revision {
		return next.SessionsNotAfter.Equal(prior.SessionsNotAfter) && next.AssertionsNotAfter.Equal(prior.AssertionsNotAfter) &&
			slices.Equal(next.RetiredKeys, prior.RetiredKeys)
	}
	i := 0
	for _, key := range next.RetiredKeys {
		if i < len(prior.RetiredKeys) && key == prior.RetiredKeys[i] {
			i++
		}
	}
	return i == len(prior.RetiredKeys)
}
