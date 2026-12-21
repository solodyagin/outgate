package controlstate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
)

const issuerA = "https://issuer-a.example"
const issuerB = "https://issuer-b.example"

func userConfig(t *testing.T) Config {
	t.Helper()
	c := configuration(t)
	c.Services = map[string][]string{"a": {"/a"}, "b": {"/b"}, "both": {"/both"}}
	c.UserRevocations = &UserRevocationConfig{Capacity: 32, MaxBatch: 32, Principals: map[string][]string{"publisher-a": {issuerA}, "publisher-a2": {issuerA}, "publisher-b": {issuerB}}, Recipients: map[string][]string{"a": {issuerA}, "b": {issuerB}, "both": {issuerB, issuerA}}}
	return c
}
func userChange(t *testing.T, revision uint64, actor string) Change {
	t.Helper()
	c := change(t, revision)
	c.Actor = actor
	return c
}
func userItem(kind, issuer, value string) UserRevocation {
	item := UserRevocation{Kind: kind, Issuer: issuer, Value: value, ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour)}
	if kind == "jti" {
		item.RecipientService = "a"
	}
	return item
}
func userSnapshot(t *testing.T, s *Store, service string, after *uint64) UserRevocationSnapshot {
	t.Helper()
	snap, err := s.UserRevocations(t.Context(), UserRevocationQuery{ServiceID: service, After: after, Epoch: s.config.Epoch})
	must(t, err)
	return snap
}

func TestCheckDelegatedUserUsesCurrentIssuerAndRecipientRevocations(t *testing.T) {
	s := fixture(t, userConfig(t))
	id := delegation.Identity{Issuer: issuerA, Target: "a", SessionID: "sid", TokenID: "jti", KeyID: "key", ExpiresAt: time.Now().Add(time.Minute)}
	_, err := s.RevokeUser(t.Context(), userChange(t, 1, "publisher-b"), userItem("sid", issuerB, id.SessionID))
	must(t, err)
	if until, err := s.CheckDelegatedUser(t.Context(), id); err != nil || !time.Now().Before(until) || until.After(id.ExpiresAt) {
		t.Fatal("foreign issuer blocked a current identity", err)
	}
	_, err = s.RevokeUser(t.Context(), userChange(t, 2, "publisher-a"), userItem("jti", issuerA, id.TokenID))
	must(t, err)
	if _, err := s.CheckDelegatedUser(t.Context(), id); !errors.Is(err, ErrDenied) {
		t.Fatal("recipient token revocation was ignored", err)
	}
	id.Target = "both"
	if _, err := s.CheckDelegatedUser(t.Context(), id); err != nil {
		t.Fatal("token revocation crossed audience boundary", err)
	}
	id.Target = "b"
	if _, err := s.CheckDelegatedUser(t.Context(), id); !errors.Is(err, ErrDenied) {
		t.Fatal("unconfigured issuer passed the recipient fence", err)
	}
}

func TestUserRevocationFullDeltaHeartbeatFilteringAndRestart(t *testing.T) {
	c := userConfig(t)
	s := fixture(t, c)
	empty := userSnapshot(t, s, "a", nil)
	if empty.Revision != 1 || empty.RequiresFull || empty.Items == nil || len(empty.Items) != 0 || empty.Epoch != c.Epoch || !empty.ValidUntil.Equal(empty.ObservedAt.Add(30*time.Second)) {
		t.Fatal("invalid initial complete snapshot")
	}
	for i, item := range []UserRevocation{userItem("sid", issuerA, "private-session"), userItem("sid", issuerB, "private-session"), userItem("jti", issuerA, "private-assertion"), userItem("issuer_key", issuerA, "key-1")} {
		actor := "publisher-a"
		if item.Issuer == issuerB {
			actor = "publisher-b"
		}
		revision, err := s.RevokeUser(t.Context(), userChange(t, uint64(i+1), actor), item)
		must(t, err)
		if revision != uint64(i+2) {
			t.Fatal("cursor not atomic")
		}
	}
	for service, want := range map[string]int{"a": 3, "b": 1, "both": 3} {
		snap := userSnapshot(t, s, service, nil)
		if len(snap.Items) != want || snap.Revision != 5 {
			t.Fatal("recipient filtering/cursor")
		}
	}
	after := uint64(2)
	delta := userSnapshot(t, s, "a", &after)
	if len(delta.Items) != 2 || delta.Revision != 5 || delta.RequiresFull {
		t.Fatal("incomplete delta")
	}
	for _, item := range delta.Items {
		if item.Kind == "sid" || item.Issuer != issuerA {
			t.Fatal("delta leaked wrong issuer/interval")
		}
	}
	after = 5
	if snap := userSnapshot(t, s, "a", &after); len(snap.Items) != 0 || snap.RequiresFull || !time.Now().Before(snap.ValidUntil) {
		t.Fatal("heartbeat")
	}
	// Unrelated control events may advance the boundary without a user event.
	_, err := s.Revoke(t.Context(), command(t, Target{Kind: "service", ServiceID: "unrelated"}, 5))
	must(t, err)
	if snap := userSnapshot(t, s, "a", &after); len(snap.Items) != 0 || snap.Revision != 6 || snap.RequiresFull {
		t.Fatal("unrelated event caused a gap")
	}
	for _, q := range []UserRevocationQuery{{ServiceID: "a", After: &after, Epoch: [32]byte{2}}, {ServiceID: "a", After: func() *uint64 { x := uint64(math.MaxUint64); return &x }(), Epoch: c.Epoch}} {
		gap, err := s.UserRevocations(t.Context(), q)
		must(t, err)
		if !gap.RequiresFull || !gap.ValidUntil.IsZero() || len(gap.Items) != 0 || gap.Revision != 6 {
			t.Fatal("gap granted freshness")
		}
	}
	must(t, s.Close())
	reopened, err := Open(t.Context(), c)
	must(t, err)
	defer reopened.Close()
	snap := userSnapshot(t, reopened, "a", nil)
	if len(snap.Items) != 3 || snap.Revision != 6 {
		t.Fatal("restart lost authoritative state")
	}
}

func TestUserRevocationRetryAuthorizationRetentionAndSafeAudit(t *testing.T) {
	s := fixture(t, userConfig(t))
	item := userItem("sid", issuerA, "do-not-publish-this-sid")
	c := userChange(t, 1, "publisher-a")
	revision, err := s.RevokeUser(t.Context(), c, item)
	must(t, err)
	again, err := s.RevokeUser(t.Context(), c, item)
	must(t, err)
	if again != revision {
		t.Fatal("retry changed cursor")
	}
	denied := c
	denied.Actor = "publisher-b"
	if _, err := s.RevokeUser(t.Context(), denied, item); !errors.Is(err, ErrDenied) {
		t.Fatal("retry bypassed issuer scope", err)
	}
	changed := c
	changed.Actor = "publisher-a2"
	if _, err := s.RevokeUser(t.Context(), changed, item); !errors.Is(err, ErrConflict) {
		t.Fatal("actor changed dedup result", err)
	}
	changed = c
	changed.Reason = "different"
	if _, err := s.RevokeUser(t.Context(), changed, item); !errors.Is(err, ErrConflict) {
		t.Fatal("payload changed dedup result", err)
	}
	shorter := item
	shorter.ExpiresAt = shorter.ExpiresAt.Add(-time.Minute)
	_, err = s.RevokeUser(t.Context(), userChange(t, 2, "publisher-a"), shorter)
	must(t, err)
	if snap := userSnapshot(t, s, "a", nil); len(snap.Items) != 1 || !snap.Items[0].ExpiresAt.Equal(item.ExpiresAt) {
		t.Fatal("retention shortened")
	}
	longer := item
	longer.ExpiresAt = longer.ExpiresAt.Add(time.Minute)
	_, err = s.RevokeUser(t.Context(), userChange(t, 3, "publisher-a"), longer)
	must(t, err)
	after := uint64(3)
	snap := userSnapshot(t, s, "a", &after)
	if len(snap.Items) != 1 || !snap.Items[0].ExpiresAt.Equal(longer.ExpiresAt) {
		t.Fatal("extension missing from delta")
	}
	events, err := s.Events(t.Context(), 0, 200)
	must(t, err)
	if len(events) != 3 || events[0].Action != userRevocationAction || events[0].Target != (Target{}) {
		t.Fatal("atomic safe audit missing")
	}
	for _, query := range []string{"SELECT result FROM security_results", "SELECT payload FROM control_outbox"} {
		rows, err := s.db.QueryContext(t.Context(), query)
		must(t, err)
		for rows.Next() {
			var data []byte
			must(t, rows.Scan(&data))
			if strings.Contains(string(data), item.Value) || strings.Contains(string(data), issuerA) {
				t.Fatal("raw user revocation leaked into audit/result")
			}
		}
		must(t, rows.Err())
		must(t, rows.Close())
	}
	must(t, s.Acknowledge(t.Context(), c.OperationID))
	if len(userSnapshot(t, s, "a", nil).Items) != 1 {
		t.Fatal("audit acknowledgement removed revocation")
	}
}

func TestUserRevocationCapacityBatchAndExpiredCleanup(t *testing.T) {
	c := userConfig(t)
	c.UserRevocations.Capacity = 2
	c.UserRevocations.MaxBatch = 1
	s := fixture(t, c)
	for i := range 2 {
		_, err := s.RevokeUser(t.Context(), userChange(t, uint64(i+1), "publisher-a"), userItem("sid", issuerA, fmt.Sprint(i)))
		must(t, err)
	}
	snap, err := s.UserRevocations(t.Context(), UserRevocationQuery{ServiceID: "a"})
	if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(snap, UserRevocationSnapshot{}) {
		t.Fatal("partial full returned", err)
	}
	after := uint64(2)
	if snap := userSnapshot(t, s, "a", &after); len(snap.Items) != 1 || snap.Revision != 3 {
		t.Fatal("bounded delta")
	}
	_, err = s.RevokeUser(t.Context(), userChange(t, 3, "publisher-a"), userItem("sid", issuerA, "overflow"))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("live entry evicted", err)
	}
	assertRevision(t, s, 3)
	_, err = s.db.ExecContext(t.Context(), "UPDATE user_revocations SET expires_sec=? WHERE value='0'", time.Now().Add(-time.Second).Unix())
	must(t, err)
	_, err = s.RevokeUser(t.Context(), userChange(t, 3, "publisher-a"), userItem("sid", issuerA, "new"))
	must(t, err)
	var count int
	must(t, s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM user_revocations").Scan(&count))
	if count != 2 {
		t.Fatal("expired cleanup/capacity")
	}
}

func TestUserRevocationAuditFailureRollsBackEveryWrite(t *testing.T) {
	for _, fault := range []string{"outbox-full", "outbox-trigger", "clock-trigger"} {
		t.Run(fault, func(t *testing.T) {
			c := userConfig(t)
			if fault == "outbox-full" {
				c.MaxOutboxBytes = 1
			}
			s := fixture(t, c)
			if fault == "outbox-trigger" {
				_, err := s.db.ExecContext(t.Context(), `CREATE TRIGGER fail_user_audit BEFORE INSERT ON control_outbox BEGIN SELECT RAISE(FAIL,'injected'); END;`)
				must(t, err)
			}
			if fault == "clock-trigger" {
				_, err := s.db.ExecContext(t.Context(), `CREATE TRIGGER fail_user_clock BEFORE UPDATE ON user_revocation_state BEGIN SELECT RAISE(FAIL,'injected'); END;`)
				must(t, err)
			}
			_, err := s.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), userItem("sid", issuerA, "session"))
			if err == nil {
				t.Fatal("fault admitted mutation")
			}
			assertRevision(t, s, 1)
			for _, table := range []string{"user_revocations", "control_operations", "security_results", "control_outbox"} {
				var count int
				must(t, s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM "+table).Scan(&count))
				if count != 0 {
					t.Fatal("partial commit", table)
				}
			}
			var watermark int64
			must(t, s.db.QueryRowContext(t.Context(), "SELECT clock_ns FROM user_revocation_state").Scan(&watermark))
			if watermark != 0 {
				t.Fatal("clock published without mutation")
			}
		})
	}
}

func TestUserRevocationConfigurationFenceAndCopiedAllowlists(t *testing.T) {
	c := userConfig(t)
	expected, err := c.normalized()
	must(t, err)
	s := fixture(t, c)
	c.UserRevocations.Principals["publisher-a"][0] = issuerB
	c.UserRevocations.Recipients["a"][0] = issuerB
	_, err = s.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), userItem("sid", issuerA, "session"))
	must(t, err)
	if snap := userSnapshot(t, s, "a", nil); len(snap.Items) != 1 || snap.Items[0].Issuer != issuerA {
		t.Fatal("caller mutated installed filter")
	}
	must(t, s.Close())
	for _, modify := range []func(*Config){func(c *Config) { c.UserRevocations = nil }, func(c *Config) { c.UserRevocations.Capacity++ }, func(c *Config) { c.UserRevocations.Principals["publisher-a"] = []string{issuerB} }, func(c *Config) { c.UserRevocations.Recipients["a"] = []string{issuerB} }} {
		changed, err := expected.normalized()
		must(t, err)
		modify(&changed)
		if opened, err := Open(t.Context(), changed); err == nil {
			opened.Close()
			t.Fatal("changed scope/config silently reused cursor")
		}
	}
	reopened, err := Open(t.Context(), expected)
	must(t, err)
	defer reopened.Close()
	if len(userSnapshot(t, reopened, "a", nil).Items) != 1 {
		t.Fatal("config rejection damaged state")
	}
	must(t, reopened.Close())
	must(t, Upgrade(t.Context(), expected)) // valid current schema is a no-op
}

func TestUserRevocationClockCorruptionAndClosedStoreFailClosed(t *testing.T) {
	for _, fault := range []string{"rollback", "hash", "missing-state", "malformed-entry", "closed"} {
		t.Run(fault, func(t *testing.T) {
			c := userConfig(t)
			s := fixture(t, c)
			item := userItem("sid", issuerA, "session")
			cmd := userChange(t, 1, "publisher-a")
			_, err := s.RevokeUser(t.Context(), cmd, item)
			must(t, err)
			switch fault {
			case "rollback":
				_, err = s.db.ExecContext(t.Context(), "UPDATE user_revocation_state SET clock_ns=?", time.Now().Add(time.Hour).UnixNano())
			case "hash":
				_, err = s.db.ExecContext(t.Context(), "UPDATE user_revocation_state SET config_hash=zeroblob(32)")
			case "missing-state":
				_, err = s.db.ExecContext(t.Context(), "DELETE FROM user_revocation_state")
			case "malformed-entry":
				_, err = s.db.ExecContext(t.Context(), "UPDATE user_revocations SET revision='0'")
			case "closed":
				err = s.Close()
			}
			must(t, err)
			snap, err := s.UserRevocations(t.Context(), UserRevocationQuery{ServiceID: "a"})
			if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(snap, UserRevocationSnapshot{}) {
				t.Fatal("bad state yielded snapshot", err)
			}
			if fault != "malformed-entry" {
				if _, err := s.RevokeUser(t.Context(), cmd, item); !errors.Is(err, ErrUnavailable) {
					t.Fatal("retry bypassed current source fence", err)
				}
			}
			if fault == "rollback" || fault == "hash" || fault == "missing-state" {
				must(t, s.Close())
				if opened, err := Open(t.Context(), c); err == nil {
					opened.Close()
					t.Fatal("bad metadata accepted after reopen")
				}
			}
		})
	}
}

func TestUserRevocationUint64AndContextAwareOwner(t *testing.T) {
	s := fixture(t, userConfig(t))
	_, err := s.db.ExecContext(t.Context(), "UPDATE control_metadata SET revision=?", fmt.Sprint(uint64(math.MaxUint64-1)))
	must(t, err)
	_, err = s.RevokeUser(t.Context(), userChange(t, math.MaxUint64-1, "publisher-a"), userItem("jti", issuerA, "assertion"))
	must(t, err)
	after := uint64(math.MaxUint64 - 1)
	if snap := userSnapshot(t, s, "a", &after); len(snap.Items) != 1 || snap.Revision != math.MaxUint64 {
		t.Fatal("uint64 cursor truncated")
	}
	_, err = s.RevokeUser(t.Context(), userChange(t, math.MaxUint64, "publisher-a"), userItem("jti", issuerA, "overflow"))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("cursor wrapped", err)
	}
	conn, err := s.connection(t.Context())
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, err = s.UserRevocations(ctx, UserRevocationQuery{ServiceID: "a"})
	if err == nil {
		t.Fatal("owner ignored context")
	}
	must(t, conn.Close())
}

func TestUserRevocationConcurrentSnapshotsAndMutations(t *testing.T) {
	s := fixture(t, userConfig(t))
	var group sync.WaitGroup
	failures := make(chan error, 2)
	group.Go(func() {
		for i := range 16 {
			_, err := s.RevokeUser(t.Context(), userChange(t, uint64(i+1), "publisher-a"), userItem("sid", issuerA, fmt.Sprint(i)))
			if err != nil {
				failures <- err
				return
			}
		}
	})
	group.Go(func() {
		for range 32 {
			snap, err := s.UserRevocations(t.Context(), UserRevocationQuery{ServiceID: "a"})
			if err != nil {
				failures <- err
				return
			}
			if snap.Revision != uint64(len(snap.Items)+1) {
				failures <- errors.New("torn entry/cursor transaction")
				return
			}
		}
	})
	group.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
}

func TestUserRevocationInvalidInputAndDisabledSource(t *testing.T) {
	s := fixture(t, userConfig(t))
	base := userItem("sid", issuerA, "session")
	for _, modify := range []func(*UserRevocation){func(e *UserRevocation) { e.Kind = "service" }, func(e *UserRevocation) { e.Value = strings.Repeat("я", 129) }, func(e *UserRevocation) { e.Value = "bad\nvalue" }, func(e *UserRevocation) { e.ExpiresAt = time.Now().Add(-time.Minute).Truncate(time.Second) }, func(e *UserRevocation) { e.ExpiresAt = e.ExpiresAt.Add(time.Nanosecond) }, func(e *UserRevocation) { e.ExpiresAt = time.Unix(maxUserRevocationSecond+1, 0) }} {
		item := base
		modify(&item)
		if _, err := s.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), item); !errors.Is(err, ErrConfig) {
			t.Fatal("invalid input admitted", err)
		}
	}
	assertRevision(t, s, 1)
	if _, err := s.UserRevocations(t.Context(), UserRevocationQuery{ServiceID: "unconfigured"}); !errors.Is(err, ErrDenied) {
		t.Fatal("unconfigured recipient admitted", err)
	}
	disabled := fixture(t, configuration(t))
	if _, err := disabled.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), base); !errors.Is(err, ErrDenied) {
		t.Fatal("disabled source admitted write", err)
	}
	if _, err := disabled.UserRevocations(t.Context(), UserRevocationQuery{ServiceID: "a"}); !errors.Is(err, ErrDenied) {
		t.Fatal("disabled source admitted snapshot", err)
	}
}

func TestUserRevocationCommitSurvivesAbruptExit(t *testing.T) {
	if os.Getenv("OUTGATE_USER_CRASH") == "1" {
		c := Config{Path: os.Getenv("OUTGATE_USER_PATH"), Epoch: [32]byte{1}, Services: map[string][]string{"a": {"/a"}}, UserRevocations: &UserRevocationConfig{Capacity: 4, MaxBatch: 4, Principals: map[string][]string{"publisher-a": {issuerA}}, Recipients: map[string][]string{"a": {issuerA}}}}
		s, err := Open(context.Background(), c)
		if err != nil {
			os.Exit(1)
		}
		_, err = s.RevokeUser(context.Background(), userChange(t, 1, "publisher-a"), userItem("sid", issuerA, "session"))
		if err != nil {
			os.Exit(2)
		}
		os.Exit(0) // committed WAL, no deferred cleanup
	}
	c := userConfig(t)
	c.Services = map[string][]string{"a": {"/a"}}
	c.UserRevocations = &UserRevocationConfig{Capacity: 4, MaxBatch: 4, Principals: map[string][]string{"publisher-a": {issuerA}}, Recipients: map[string][]string{"a": {issuerA}}}
	must(t, Initialize(t.Context(), c))
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestUserRevocationCommitSurvivesAbruptExit$")
	child.Env = append(os.Environ(), "OUTGATE_USER_CRASH=1", "OUTGATE_USER_PATH="+c.Path)
	if data, err := child.CombinedOutput(); err != nil {
		t.Fatalf("crash helper: %v (%s)", err, data)
	}
	s, err := Open(t.Context(), c)
	must(t, err)
	defer s.Close()
	if snap := userSnapshot(t, s, "a", nil); snap.Revision != 2 || len(snap.Items) != 1 {
		t.Fatal("abrupt exit lost committed revoke")
	}
	events, err := s.Events(t.Context(), 0, 10)
	must(t, err)
	if len(events) != 1 || events[0].Action != userRevocationAction {
		t.Fatal("crash lost audit")
	}
	// Persisted operation results contain no raw user identifiers.
	var data []byte
	must(t, s.db.QueryRowContext(t.Context(), "SELECT result FROM security_results").Scan(&data))
	var result map[string]string
	must(t, json.Unmarshal(data, &result))
	if result["revision"] != "2" {
		t.Fatal("crash lost safe result")
	}
}

func TestUserRevocationJTIAudienceBinding(t *testing.T) {
	s := fixture(t, userConfig(t))
	item := userItem("jti", issuerA, "target-specific-assertion")
	_, err := s.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), item)
	must(t, err)
	if len(userSnapshot(t, s, "a", nil).Items) != 1 || len(userSnapshot(t, s, "both", nil).Items) != 0 {
		t.Fatal("target-specific jti leaked to another recipient")
	}
	item.RecipientService = "both"
	if _, err := s.RevokeUser(t.Context(), userChange(t, 2, "publisher-a"), item); !errors.Is(err, ErrConflict) {
		t.Fatal("issuer jti rebound to another audience", err)
	}
	item.Value = "another-assertion"
	item.RecipientService = "b"
	if _, err := s.RevokeUser(t.Context(), userChange(t, 2, "publisher-a"), item); !errors.Is(err, ErrConfig) {
		t.Fatal("issuer/recipient mismatch admitted", err)
	}
	item.RecipientService = ""
	if _, err := s.RevokeUser(t.Context(), userChange(t, 2, "publisher-a"), item); !errors.Is(err, ErrConfig) {
		t.Fatal("unscoped jti admitted", err)
	}
	assertRevision(t, s, 2)
}

func TestUserRevocationSnapshotClockWriteFailureAndFileLoss(t *testing.T) {
	for _, fault := range []string{"clock-write", "missing-wal", "replaced-db"} {
		t.Run(fault, func(t *testing.T) {
			c := userConfig(t)
			s := fixture(t, c)
			_, err := s.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), userItem("sid", issuerA, "session"))
			must(t, err)
			switch fault {
			case "clock-write":
				_, err = s.db.ExecContext(t.Context(), `CREATE TRIGGER fail_snapshot_clock BEFORE UPDATE ON user_revocation_state BEGIN SELECT RAISE(FAIL,'injected'); END;`)
			case "missing-wal":
				// Release idle SQLite handles, not the live pool/store: Windows
				// rejects removal/rename while the driver owns those handles.
				s.db.SetMaxIdleConns(0)
				err = os.Remove(c.Path + "-wal")
			case "replaced-db":
				s.db.SetMaxIdleConns(0)
				err = os.Rename(c.Path, c.Path+".old")
				must(t, err)
				err = os.WriteFile(c.Path, []byte("replacement"), 0600)
			}
			must(t, err)
			snap, err := s.UserRevocations(t.Context(), UserRevocationQuery{ServiceID: "a"})
			if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(snap, UserRevocationSnapshot{}) {
				t.Fatal("snapshot exposed without durable/fenced clock", err)
			}
		})
	}
}

func TestUserRevocationConfigurationBounds(t *testing.T) {
	for _, modify := range []func(*Config){
		func(c *Config) { c.UserRevocations.Capacity = 0 },
		func(c *Config) { c.UserRevocations.MaxBatch = 4097 },
		func(c *Config) { c.UserRevocations.Recipients["unknown"] = []string{issuerA} },
		func(c *Config) { c.UserRevocations.Recipients["a"] = []string{issuerA, issuerA} },
		func(c *Config) { c.UserRevocations.Recipients["a"] = []string{"https://unprovisioned.example"} },
		func(c *Config) { c.UserRevocations.Principals["publisher-a"] = []string{strings.Repeat("a", 2049)} },
	} {
		c := userConfig(t)
		modify(&c)
		if err := Initialize(t.Context(), c); !errors.Is(err, ErrConfig) {
			t.Fatal("invalid source provisioning", err)
		}
	}
}

func TestUserRevocationCleanupWorkIsBounded(t *testing.T) {
	c := userConfig(t)
	c.UserRevocations.Capacity = 4100
	c.UserRevocations.MaxBatch = 4096
	s := fixture(t, c)
	_, err := s.db.ExecContext(t.Context(), `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<4100) INSERT INTO user_revocations(kind,issuer,value,expires_sec,revision,recipient) SELECT 'sid',?,CAST(i AS TEXT),?,'1','' FROM n`, issuerA, time.Now().Add(-time.Hour).Unix())
	must(t, err)
	_, err = s.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), userItem("sid", issuerA, "current"))
	must(t, err)
	var count int
	must(t, s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM user_revocations").Scan(&count))
	if count != 5 {
		t.Fatal("cleanup exceeded its4096 row bound")
	}
	if snap := userSnapshot(t, s, "a", nil); len(snap.Items) != 1 {
		t.Fatal("expired rows escaped into snapshot")
	}
}

func TestUserRevocationSnapshotSurvivesIdleConnectionRetirement(t *testing.T) {
	s := fixture(t, userConfig(t))
	_, err := s.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), userItem("sid", issuerA, "session"))
	must(t, err)
	s.db.SetMaxIdleConns(0)
	if s.db.Stats().OpenConnections != 0 {
		t.Fatal("idle driver connection retained")
	}
	snapshot := userSnapshot(t, s, "a", nil)
	if snapshot.Revision != 2 || len(snapshot.Items) != 1 {
		t.Fatal("retiring SQL handles closed the authority")
	}
}
