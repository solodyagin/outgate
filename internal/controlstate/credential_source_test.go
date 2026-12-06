package controlstate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func credentialConfig(t *testing.T) Config {
	t.Helper()
	c := configuration(t)
	c.Services = map[string][]string{"a": {"/a"}, "b": {"/b"}, "both": {"/both"}}
	c.CredentialRevocations = &CredentialRevocationConfig{Capacity: 32, MaxBatch: 32, Recipients: map[string][]string{"a": {"a", "sender"}, "b": {"b"}, "both": {"a", "b", "both", "sender"}}}
	return c
}
func credentialSnapshot(t *testing.T, s *Store, service string, after *uint64) CredentialRevocationSnapshot {
	t.Helper()
	snapshot, err := s.CredentialRevocations(t.Context(), CredentialRevocationQuery{ServiceID: service, After: after, Epoch: s.config.Epoch})
	must(t, err)
	return snapshot
}
func revokeCredential(t *testing.T, s *Store, target Target) Command {
	t.Helper()
	revision, err := s.Revision(t.Context())
	must(t, err)
	c := command(t, target, revision)
	_, err = s.Revoke(t.Context(), c)
	must(t, err)
	return c
}

func TestCredentialSourceAtomicFullDeltaFilteringAndRestart(t *testing.T) {
	c := credentialConfig(t)
	s := fixture(t, c)
	// Caller maps/slices must not alter the provisioned immutable filter.
	c.CredentialRevocations.Recipients["a"][1] = "unrelated"
	empty := credentialSnapshot(t, s, "a", nil)
	if empty.Cursor != 0 || empty.RequiresFull || empty.Items == nil || len(empty.Items) != 0 || !empty.ValidUntil.Equal(empty.ObservedAt.Add(5*time.Second)) {
		t.Fatal("initial source snapshot")
	}
	first := revokeCredential(t, s, Target{Kind: "service", ServiceID: "sender"})
	revokeCredential(t, s, Target{Kind: "spki_sha256", ServiceID: "b", Value: strings.Repeat("a", 64)})
	revokeCredential(t, s, Target{Kind: "hmac_key_id", ServiceID: "a", Value: "key-1"})
	revokeCredential(t, s, Target{Kind: "certificate_serial", ServiceID: "elsewhere", Value: "71ab"})
	for service, want := range map[string]int{"a": 2, "b": 1, "both": 3} {
		snapshot := credentialSnapshot(t, s, service, nil)
		if snapshot.Cursor != 4 || len(snapshot.Items) != want || snapshot.RequiresFull {
			t.Fatal("filter/cursor", service, snapshot)
		}
		for _, item := range snapshot.Items {
			if item.ServiceID == "elsewhere" {
				t.Fatal("foreign credential leaked")
			}
		}
	}
	after := uint64(1)
	delta := credentialSnapshot(t, s, "a", &after)
	if delta.Cursor != 4 || len(delta.Items) != 1 || delta.Items[0].Value != "key-1" {
		t.Fatal("incomplete delta", delta)
	}
	after = 4
	if heartbeat := credentialSnapshot(t, s, "a", &after); len(heartbeat.Items) != 0 || heartbeat.RequiresFull {
		t.Fatal("heartbeat")
	}
	// Committed operation retry preserves its old CAS and never advances the feed.
	_, err := s.Revoke(t.Context(), first)
	must(t, err)
	if snapshot := credentialSnapshot(t, s, "a", &after); snapshot.Cursor != 4 || len(snapshot.Items) != 0 {
		t.Fatal("retry duplicated source event")
	}
	// Unrelated control mutation is independent of the credential cursor.
	_, err = s.ReplaceAccess(t.Context(), change(t, 5), AccessSnapshot{Policies: []AccessPolicy{}, InternalOnly: []InternalOnly{}})
	if err != nil {
		t.Fatal("unrelated mutation", err)
	}
	if snapshot := credentialSnapshot(t, s, "a", nil); snapshot.Cursor != 4 {
		t.Fatal("control revision became credential cursor")
	}
	current := s.config
	must(t, s.Close())
	reopened, err := Open(t.Context(), current)
	must(t, err)
	defer reopened.Close()
	if snapshot := credentialSnapshot(t, reopened, "a", nil); snapshot.Cursor != 4 || len(snapshot.Items) != 2 {
		t.Fatal("restart lost permanent tombstones")
	}
}

func TestCredentialSourceGapFloorScopeAndProvisionedConfig(t *testing.T) {
	c := credentialConfig(t)
	s := fixture(t, c)
	revokeCredential(t, s, Target{Kind: "service", ServiceID: "a"})
	for _, q := range []CredentialRevocationQuery{{ServiceID: "unknown"}, {ServiceID: "a/../b"}} {
		if _, err := s.CredentialRevocations(t.Context(), q); !errors.Is(err, ErrDenied) {
			t.Fatal("unauthorized recipient", err)
		}
	}
	future := uint64(2)
	zero := uint64(0)
	for _, q := range []CredentialRevocationQuery{{ServiceID: "a", After: &future, Epoch: c.Epoch}, {ServiceID: "a", After: &zero, Epoch: [32]byte{9}}} {
		gap, err := s.CredentialRevocations(t.Context(), q)
		must(t, err)
		if !gap.RequiresFull || !gap.ValidUntil.IsZero() || len(gap.Items) != 0 || gap.Cursor != 1 {
			t.Fatal("gap granted freshness")
		}
	}
	// Protected SQL fault seam models a provisioned continuity floor. This step
	// intentionally supplies no unauthenticated/automatic filter-update operation.
	_, err := s.db.ExecContext(t.Context(), "UPDATE credential_recipient_floors SET cursor='1' WHERE service_id='a'")
	must(t, err)
	if gap := credentialSnapshot(t, s, "a", &zero); !gap.RequiresFull || !gap.ValidUntil.IsZero() {
		t.Fatal("pre-floor delta accepted")
	}
	if full := credentialSnapshot(t, s, "a", nil); full.RequiresFull || len(full.Items) != 1 {
		t.Fatal("floor blocked complete Full")
	}
	current := s.config
	must(t, s.Close())
	changed := current
	copyConfig := *current.CredentialRevocations
	changed.CredentialRevocations = &copyConfig
	changed.CredentialRevocations.MaxBatch--
	if opened, err := Open(t.Context(), changed); err == nil {
		opened.Close()
		t.Fatal("config hash drift accepted")
	}
	current.CredentialRevocations.Recipients["a"] = []string{"a", "other"}
	if opened, err := Open(t.Context(), current); err == nil {
		opened.Close()
		t.Fatal("filter drift accepted")
	}
}

func TestCredentialSourceCapacityAndTransactionalFailure(t *testing.T) {
	c := credentialConfig(t)
	c.CredentialRevocations.Capacity = 1
	c.CredentialRevocations.MaxBatch = 1
	s := fixture(t, c)
	first := revokeCredential(t, s, Target{Kind: "service", ServiceID: "a"})
	_, err := s.Revoke(t.Context(), command(t, Target{Kind: "service", ServiceID: "b"}, 2))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("capacity evicted permanent tombstone", err)
	}
	assertRevision(t, s, 2)
	if snapshot := credentialSnapshot(t, s, "both", nil); snapshot.Cursor != 1 || len(snapshot.Items) != 1 {
		t.Fatal("capacity failure changed feed")
	}
	_, err = s.Revoke(t.Context(), first)
	must(t, err)
	c = credentialConfig(t)
	s = fixture(t, c)
	_, err = s.db.ExecContext(t.Context(), `CREATE TRIGGER reject_credential_feed BEFORE INSERT ON credential_revocation_feed BEGIN SELECT RAISE(ABORT,'private fault'); END;`)
	must(t, err)
	target := Target{Kind: "service", ServiceID: "a"}
	_, err = s.Revoke(t.Context(), command(t, target, 1))
	if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "private") {
		t.Fatal("unsafe feed fault", err)
	}
	assertRevision(t, s, 1)
	revoked, err := s.IsRevoked(t.Context(), target)
	must(t, err)
	if revoked {
		t.Fatal("feed fault committed tombstone")
	}
	if snapshot := credentialSnapshot(t, s, "a", nil); snapshot.Cursor != 0 || len(snapshot.Items) != 0 {
		t.Fatal("feed fault advanced cursor")
	}
	events, err := s.Events(t.Context(), 0, 200)
	must(t, err)
	if len(events) != 0 {
		t.Fatal("feed fault committed audit")
	}
}

func TestCredentialSourceRejectsIncompleteBatchClockAndCorruptState(t *testing.T) {
	c := credentialConfig(t)
	c.CredentialRevocations.MaxBatch = 1
	s := fixture(t, c)
	revokeCredential(t, s, Target{Kind: "service", ServiceID: "a"})
	revokeCredential(t, s, Target{Kind: "hmac_key_id", ServiceID: "a", Value: "key"})
	if _, err := s.CredentialRevocations(t.Context(), CredentialRevocationQuery{ServiceID: "a"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("truncated Full success")
	}
	after := uint64(1)
	if snapshot := credentialSnapshot(t, s, "a", &after); len(snapshot.Items) != 1 {
		t.Fatal("bounded delta refused")
	}
	for name, sqlText := range map[string]string{
		"clock":          "UPDATE credential_source_state SET clock_ns=9223372036854775807",
		"coverage":       "DELETE FROM credential_revocation_feed WHERE service_id='a'",
		"floor":          "UPDATE credential_recipient_floors SET cursor='18446744073709551615' WHERE service_id='a'",
		"invalid_target": "UPDATE credential_revocations SET value='BAD' WHERE kind='certificate_serial'",
	} {
		t.Run(name, func(t *testing.T) {
			c := credentialConfig(t)
			s := fixture(t, c)
			revokeCredential(t, s, Target{Kind: "certificate_serial", ServiceID: "a", Value: "71ab"})
			if name == "invalid_target" {
				// Keep the FK in place while simulating legacy noncanonical stored data.
				_, err := s.db.ExecContext(t.Context(), "PRAGMA foreign_keys=OFF")
				must(t, err)
				_, err = s.db.ExecContext(t.Context(), "UPDATE credential_revocation_feed SET value='BAD'")
				must(t, err)
			}
			_, err := s.db.ExecContext(t.Context(), sqlText)
			must(t, err)
			if name == "invalid_target" {
				_, err = s.db.ExecContext(t.Context(), "PRAGMA foreign_keys=ON")
				must(t, err)
			}
			if _, err := s.CredentialRevocations(t.Context(), CredentialRevocationQuery{ServiceID: "a"}); !errors.Is(err, ErrUnavailable) {
				t.Fatal("corrupt state allowed snapshot", err)
			}
		})
	}
}

func TestCredentialSourceCanonicalKindsAndConcurrentBoundary(t *testing.T) {
	c := credentialConfig(t)
	s := fixture(t, c)
	for _, target := range []Target{{Kind: "certificate_serial", ServiceID: "a", Value: "071ab"}, {Kind: "certificate_serial", ServiceID: "a", Value: "71AB"}, {Kind: "certificate_serial", ServiceID: "a", Value: "not-hex"}} {
		if _, err := s.Revoke(t.Context(), command(t, target, 1)); !errors.Is(err, ErrConfig) {
			t.Fatal("noncanonical serial accepted", err)
		}
	}
	// Every successful projection must contain exactly the permanent events up to
	// its sequence. Writers use independent CAS, readers cannot mix boundaries.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 0; n < 10; n++ {
			snapshot, err := s.CredentialRevocations(t.Context(), CredentialRevocationQuery{ServiceID: "a"})
			if err != nil {
				t.Error(err)
				return
			}
			if uint64(len(snapshot.Items)) != snapshot.Cursor {
				t.Error("mixed credential boundary")
			}
		}
	}()
	for n := 0; n < 10; n++ {
		revokeCredential(t, s, Target{Kind: "hmac_key_id", ServiceID: "a", Value: fmt.Sprintf("key-%d", n)})
	}
	wg.Wait()
	// uint64 maximum is a valid persisted sequence, but no new event may wrap it.
	_, err := s.db.ExecContext(t.Context(), "UPDATE credential_source_state SET cursor=?", fmt.Sprint(uint64(math.MaxUint64)))
	must(t, err)
	if snapshot := credentialSnapshot(t, s, "a", nil); snapshot.Cursor != math.MaxUint64 {
		t.Fatal("uint64 source boundary lost")
	}
	_, err = s.Revoke(t.Context(), command(t, Target{Kind: "service", ServiceID: "a"}, 11))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("credential sequence overflow")
	}
	assertRevision(t, s, 11)
}

func credentialLegacyV5(t *testing.T) (Config, Target, uint64) {
	t.Helper()
	c := userConfig(t)
	s := fixture(t, c)
	_, err := s.RevokeUser(t.Context(), userChange(t, 1, "publisher-a"), userItem("sid", issuerA, "retained-session"))
	must(t, err)
	target := Target{Kind: "certificate_serial", ServiceID: "a", Value: "legacy SERIAL"}
	revokeCredential(t, s, target)
	revision, err := s.Revision(t.Context())
	must(t, err)
	_, err = s.db.ExecContext(t.Context(), `BEGIN IMMEDIATE;
 DROP TABLE credential_recipient_floors;
 DROP TABLE credential_revocation_feed;
 DROP TABLE credential_source_state;
 ALTER TABLE control_metadata RENAME TO metadata_v6;
 CREATE TABLE control_metadata(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL CHECK(version=5),epoch BLOB NOT NULL CHECK(length(epoch)=32),revision TEXT NOT NULL) STRICT;
 INSERT INTO control_metadata SELECT id,5,epoch,revision FROM metadata_v6;
 DROP TABLE metadata_v6;
 COMMIT;`)
	must(t, err)
	must(t, s.Close())
	return c, target, revision
}

func TestCredentialSourceV5UpgradePreservesUserAndCredentialHistory(t *testing.T) {
	c, target, revision := credentialLegacyV5(t)
	if current, err := Open(t.Context(), c); err == nil {
		current.Close()
		t.Fatal("implicit v5 migration")
	}
	enabled := c
	enabled.CredentialRevocations = &CredentialRevocationConfig{Capacity: 32, MaxBatch: 32, Recipients: map[string][]string{"a": {"a"}}}
	if err := Upgrade(t.Context(), enabled); !errors.Is(err, ErrConfig) {
		t.Fatal("legacy source silently enabled", err)
	}
	old, err := openVersion(t.Context(), c, 5)
	must(t, err)
	must(t, old.Close())
	must(t, Upgrade(t.Context(), c))
	must(t, Upgrade(t.Context(), c))
	if old, err := openVersion(t.Context(), c, 5); err == nil {
		old.Close()
		t.Fatal("old reader accepted v6")
	}
	s, err := Open(t.Context(), c)
	must(t, err)
	defer s.Close()
	assertRevision(t, s, revision)
	revoked, err := s.IsRevoked(t.Context(), target)
	must(t, err)
	if !revoked {
		t.Fatal("upgrade lost permanent legacy target")
	}
	if snapshot := userSnapshot(t, s, "a", nil); len(snapshot.Items) != 1 || snapshot.Items[0].Value != "retained-session" {
		t.Fatal("upgrade lost enabled user source")
	}
	events, err := s.Events(t.Context(), 0, 200)
	must(t, err)
	if len(events) != 2 {
		t.Fatal("upgrade lost audit")
	}
	if _, err := s.CredentialRevocations(t.Context(), CredentialRevocationQuery{ServiceID: "a"}); !errors.Is(err, ErrDenied) {
		t.Fatal("upgrade enabled credential source")
	}
	must(t, s.Close())
	if current, err := Open(t.Context(), enabled); err == nil {
		current.Close()
		t.Fatal("changed startup config enabled migration sentinel")
	}
}
func TestCredentialSourceV5UpgradeFailureRollsBack(t *testing.T) {
	c, _, revision := credentialLegacyV5(t)
	old, err := openVersion(t.Context(), c, 5)
	must(t, err)
	_, err = old.db.ExecContext(t.Context(), "CREATE TABLE credential_source_state(conflict TEXT)")
	must(t, err)
	must(t, old.Close())
	if err := Upgrade(t.Context(), c); !errors.Is(err, ErrUnavailable) {
		t.Fatal("conflicting migration accepted", err)
	}
	old, err = openVersion(t.Context(), c, 5)
	must(t, err)
	defer old.Close()
	assertRevision(t, old, revision)
	var count int
	must(t, old.db.QueryRowContext(t.Context(), "SELECT count(*) FROM sqlite_master WHERE name IN ('credential_revocation_feed','credential_recipient_floors')").Scan(&count))
	if count != 0 {
		t.Fatal("partial v6 source tables survived rollback")
	}
}

func TestCredentialSourcePolicyCoverageBeforePublication(t *testing.T) {
	c := credentialConfig(t)
	s := fixture(t, c)
	policy := AccessSnapshot{Policies: []AccessPolicy{{Caller: "b", Target: "a", Paths: []string{"/a"}, Methods: []string{"GET"}, AllowBackground: true}}, InternalOnly: []InternalOnly{}}
	if _, err := s.ReplaceAccess(t.Context(), change(t, 1), policy); !errors.Is(err, ErrConfig) {
		t.Fatal("policy allowed peer absent from source filter", err)
	}
	assertRevision(t, s, 1)
	// Authenticated bootstrap must explicitly cover the policy peers before the
	// installation is created. Runtime source config is not silently rewritten.
	c = credentialConfig(t)
	c.CredentialRevocations.Recipients["a"] = []string{"a", "b", "sender"}
	c.CredentialRevocations.Recipients["b"] = []string{"a", "b"}
	s = fixture(t, c)
	_, err := s.ReplaceAccess(t.Context(), change(t, 1), policy)
	must(t, err)
	if snapshot := credentialSnapshot(t, s, "a", nil); snapshot.Cursor != 0 || len(snapshot.Items) != 0 {
		t.Fatal("policy mutated credential sequence")
	}
	// Corrupt/out-of-band policy publication cannot produce a positive source.
	policy.Policies[0].Caller = "both"
	raw, err := json.Marshal(policy)
	must(t, err)
	_, err = s.db.ExecContext(t.Context(), "UPDATE access_snapshot SET payload=? WHERE id=1", raw)
	must(t, err)
	if _, err := s.CredentialRevocations(t.Context(), CredentialRevocationQuery{ServiceID: "a"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("incomplete policy filter was served", err)
	}
}

func TestCredentialSourceConfigAndContextBounds(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(c *Config) { c.CredentialRevocations.Capacity = 0 },
		func(c *Config) { c.CredentialRevocations.MaxBatch = 4097 },
		func(c *Config) { c.CredentialRevocations.Recipients = map[string][]string{} },
		func(c *Config) { c.CredentialRevocations.Recipients["unknown"] = []string{"unknown"} },
		func(c *Config) { c.CredentialRevocations.Recipients["a"] = []string{"sender"} },
		func(c *Config) { c.CredentialRevocations.Recipients["a"] = []string{"a", "a"} },
		func(c *Config) { c.CredentialRevocations.Recipients["a"] = []string{"a", "bad/owner"} },
	} {
		c := credentialConfig(t)
		mutate(&c)
		if err := Initialize(t.Context(), c); !errors.Is(err, ErrConfig) {
			t.Fatal("invalid provisioned config", err)
		}
	}
	c := credentialConfig(t)
	s := fixture(t, c)
	if _, err := s.CredentialRevocations(nil, CredentialRevocationQuery{ServiceID: "a"}); !errors.Is(err, ErrConfig) {
		t.Fatal("nil context accepted")
	}
	held, err := s.connection(t.Context())
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := s.CredentialRevocations(ctx, CredentialRevocationQuery{ServiceID: "a"}); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("queued cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("source ignored queue cancellation")
	}
	must(t, held.Close())
	if snapshot := credentialSnapshot(t, s, "a", nil); snapshot.Cursor != 0 {
		t.Fatal("queued failure mutated source")
	}
}

func TestCredentialSourceAbruptCommittedRestart(t *testing.T) {
	if os.Getenv("OUTGATE_CREDENTIAL_CRASH_CHILD") == "1" {
		c := credentialConfig(t)
		c.Path = os.Getenv("OUTGATE_CREDENTIAL_CRASH_PATH")
		s, err := Open(t.Context(), c)
		must(t, err)
		revokeCredential(t, s, Target{Kind: "service", ServiceID: "a"})
		os.Exit(42)
	}
	c := credentialConfig(t)
	must(t, Initialize(t.Context(), c))
	child := exec.Command(os.Args[0], "-test.run=^TestCredentialSourceAbruptCommittedRestart$")
	child.Env = append(os.Environ(), "OUTGATE_CREDENTIAL_CRASH_CHILD=1", "OUTGATE_CREDENTIAL_CRASH_PATH="+c.Path)
	output, err := child.CombinedOutput()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || exited.ExitCode() != 42 {
		t.Fatalf("unexpected crash child: %v %s", err, output)
	}
	s, err := Open(t.Context(), c)
	must(t, err)
	defer s.Close()
	if snapshot := credentialSnapshot(t, s, "a", nil); snapshot.Cursor != 1 || len(snapshot.Items) != 1 {
		t.Fatal("abrupt restart lost source commit")
	}
	assertRevision(t, s, 2)
	events, err := s.Events(t.Context(), 0, 200)
	must(t, err)
	if len(events) != 1 {
		t.Fatal("abrupt restart lost audit commit")
	}
}

type expiredCredentialContext struct{ context.Context }

func (expiredCredentialContext) Deadline() (time.Time, bool) {
	return time.Now().Add(-time.Second), true
}

func TestCredentialSourceFileClockWriteAndContextFences(t *testing.T) {
	for _, fault := range []string{"clock-write", "wal-loss", "db-replace", "closed"} {
		t.Run(fault, func(t *testing.T) {
			c := credentialConfig(t)
			s := fixture(t, c)
			revokeCredential(t, s, Target{Kind: "service", ServiceID: "a"})
			var err error
			switch fault {
			case "clock-write":
				_, err = s.db.ExecContext(t.Context(), `CREATE TRIGGER reject_source_clock BEFORE UPDATE ON credential_source_state BEGIN SELECT RAISE(ABORT,'private clock fault'); END;`)
			case "wal-loss":
				s.db.SetMaxIdleConns(0)
				err = os.Remove(c.Path + "-wal")
			case "db-replace":
				s.db.SetMaxIdleConns(0)
				err = os.Rename(c.Path, c.Path+".old")
				must(t, err)
				err = os.WriteFile(c.Path, []byte("replacement"), 0600)
			case "closed":
				err = s.Close()
			}
			must(t, err)
			snapshot, err := s.CredentialRevocations(t.Context(), CredentialRevocationQuery{ServiceID: "a"})
			if !errors.Is(err, ErrUnavailable) || !snapshot.ValidUntil.IsZero() || snapshot.Items != nil || snapshot.Cursor != 0 {
				t.Fatal("fault returned positive/partial snapshot", err)
			}
		})
	}
	c := credentialConfig(t)
	s := fixture(t, c)
	if _, err := s.CredentialRevocations(expiredCredentialContext{t.Context()}, CredentialRevocationQuery{ServiceID: "a"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("absolute expired context accepted")
	}
	// A malformed hash cannot alias the disabled-source empty sentinel via SQL NULL.
	disabled := fixture(t, configuration(t))
	_, err := disabled.db.ExecContext(t.Context(), "PRAGMA ignore_check_constraints=ON")
	must(t, err)
	_, err = disabled.db.ExecContext(t.Context(), "UPDATE credential_source_state SET config_hash=zeroblob(17)")
	must(t, err)
	config := disabled.config
	must(t, disabled.Close())
	if opened, err := Open(t.Context(), config); err == nil {
		opened.Close()
		t.Fatal("malformed hash aliased disabled sentinel")
	}
}

func TestCredentialSourceMalformedOldCursorCannotHideBehindDelta(t *testing.T) {
	c := credentialConfig(t)
	s := fixture(t, c)
	revokeCredential(t, s, Target{Kind: "service", ServiceID: "a"})
	revokeCredential(t, s, Target{Kind: "hmac_key_id", ServiceID: "a", Value: "key"})
	_, err := s.db.ExecContext(t.Context(), "PRAGMA ignore_check_constraints=ON")
	must(t, err)
	_, err = s.db.ExecContext(t.Context(), "UPDATE credential_revocation_feed SET cursor=? WHERE cursor='1'", "1\x00"+strings.Repeat("x", 65536))
	must(t, err)
	after := uint64(2)
	if _, err := s.CredentialRevocations(t.Context(), CredentialRevocationQuery{ServiceID: "a", After: &after, Epoch: c.Epoch}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("corrupt old cursor disappeared behind delta predicate", err)
	}
}
