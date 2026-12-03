package controlstate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/solodyagin/outgate/internal/peeridentity"
)

type publisherFixture struct {
	s       *Store
	p       *UserPublisher
	state   *tls.ConnectionState
	grant   string
	command UserPublication
	policy  PublisherPolicy
	hook    func()
	failure error
	calls   int
}

func newPublisherFixture(t *testing.T) *publisherFixture {
	t.Helper()
	cfg := securityConfig(t)
	cfg.UserRevocations = &UserRevocationConfig{Capacity: 8, MaxBatch: 8, Principals: map[string][]string{"reports": {issuerA}}, Recipients: map[string][]string{"reports": {issuerA}, "other": {issuerA}}}
	s := fixture(t, cfg)
	uri, err := url.Parse("spiffe://test.example/service/reports/instance/reports-1")
	must(t, err)
	cert := &x509.Certificate{Raw: []byte("verified-test-leaf"), RawSubjectPublicKeyInfo: []byte("test-spki"), SerialNumber: big.NewInt(71), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{uri}}
	state := &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	b := binding()
	hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	b.SPKI = hex.EncodeToString(hash[:])
	issued, err := s.IssueGrant(t.Context(), change(t, 1), b)
	must(t, err)
	f := &publisherFixture{s: s, state: state, grant: issued.Record.GrantID, command: UserPublication{OperationID: change(t, 2).OperationID, Epoch: cfg.Epoch, ExpectedRevision: 2, Reason: "private-reason", Item: userItem("sid", issuerA, "private-user-id")}}
	f.policy = PublisherPolicy{SessionRevoke: true, KeyRevoke: true, RetainUntil: f.command.Item.ExpiresAt, PermanentKeyRetirement: true}
	f.p, err = NewUserPublisher(UserPublisherConfig{Store: s, TrustDomain: "test.example", Authorize: func(ctx context.Context, p peeridentity.Peer, g GrantRecord, item UserRevocation) (PublisherPolicy, error) {
		f.calls++
		if p.ServiceID != "reports" || g.GrantID != f.grant || item.Issuer != issuerA {
			t.Fatal("authority received wrong binding")
		}
		if f.hook != nil {
			f.hook()
		}
		policy := f.policy
		if policy.ValidUntil.IsZero() {
			policy.ValidUntil = time.Now().Add(4 * time.Second)
		}
		return policy, f.failure
	}})
	must(t, err)
	return f
}
func (f *publisherFixture) publish(t *testing.T) (UserPublicationReceipt, error) {
	t.Helper()
	return f.p.Publish(t.Context(), f.state, f.grant, f.command)
}

func TestUserPublisherReceiptRetryCASAndSafeAudit(t *testing.T) {
	f := newPublisherFixture(t)
	first, err := f.publish(t)
	must(t, err)
	if first.OperationID != f.command.OperationID || first.Epoch != f.command.Epoch || first.Revision != 3 {
		t.Fatal("wrong receipt")
	}
	f.policy.RetainUntil = time.Time{} // retention is not reevaluated for committed retries
	again, err := f.publish(t)
	must(t, err)
	if again != first || f.calls != 2 {
		t.Fatal("retry omitted authorization or changed receipt")
	}
	original := f.command
	f.command.Reason = "changed"
	if _, err = f.publish(t); !errors.Is(err, ErrOperationConflict) {
		t.Fatal("payload conflict", err)
	}
	f.command = original
	f.command.OperationID = change(t, 2).OperationID
	if _, err = f.publish(t); !errors.Is(err, ErrRevisionConflict) {
		t.Fatal("CAS must differ from operation conflict", err)
	}
	// A failed CAS never reserves the key.
	f.command.ExpectedRevision = 3
	f.policy.RetainUntil = original.Item.ExpiresAt
	_, err = f.publish(t)
	must(t, err)
	var count int
	must(t, f.s.db.QueryRow("SELECT count(*) FROM user_revocations").Scan(&count))
	if count != 1 {
		t.Fatal("duplicate row")
	}
	events, err := f.s.Events(t.Context(), 0, 10)
	must(t, err)
	if len(events) != 3 {
		t.Fatal("retry/CAS produced audit")
	}
	for _, e := range events[1:] {
		if e.Actor == "reports" || strings.Contains(e.Reason, "private") || e.Target != (Target{}) || e.Action != "user_published" {
			t.Fatal("unsafe audit")
		}
	}
	var result string
	must(t, f.s.db.QueryRow("SELECT CAST(result AS TEXT) FROM security_results WHERE id=?", original.OperationID).Scan(&result))
	if strings.Contains(result, "private") || strings.Contains(result, issuerA) || strings.Contains(result, f.grant) {
		t.Fatal("unsafe result")
	}
}

func TestUserPublisherGuardsBeforeCommittedLookup(t *testing.T) {
	for _, fault := range []string{"grant", "service", "spki", "serial", "generation", "source", "clock", "epoch", "policy", "permission", "certificate", "unverified", "instance"} {
		t.Run(fault, func(t *testing.T) {
			f := newPublisherFixture(t)
			_, err := f.publish(t)
			must(t, err)
			want := ErrDenied
			switch fault {
			case "grant", "service", "spki", "serial":
				target := Target{Kind: "grant_id", ServiceID: "reports", Value: f.grant}
				if fault == "service" {
					target = Target{Kind: "service", ServiceID: "reports"}
				}
				if fault == "spki" {
					hash := sha256.Sum256(f.state.PeerCertificates[0].RawSubjectPublicKeyInfo)
					target = Target{Kind: "spki_sha256", ServiceID: "reports", Value: hex.EncodeToString(hash[:])}
				}
				if fault == "serial" {
					target = Target{Kind: "certificate_serial", ServiceID: "reports", Value: "47"}
				}
				_, err = f.s.Revoke(t.Context(), command(t, target, 3))
				must(t, err)
			case "generation":
				_, err = f.s.db.Exec("INSERT INTO registration_generations VALUES(?,?,?,?)", "reports-1", "reports", "8", f.grant)
				must(t, err)
			case "source":
				_, err = f.s.db.Exec("UPDATE user_revocation_state SET config_hash=zeroblob(32)")
				must(t, err)
				want = ErrUnavailable
			case "clock":
				_, err = f.s.db.Exec("UPDATE user_revocation_state SET clock_ns=?", time.Now().Add(time.Hour).UnixNano())
				must(t, err)
				want = ErrUnavailable
			case "epoch":
				f.command.Epoch = [32]byte{9}
				want = ErrEpochMismatch
			case "policy":
				f.failure = ErrUnavailable
				want = ErrUnavailable
			case "permission":
				f.policy.SessionRevoke = false
			case "certificate":
				f.state.PeerCertificates[0].NotAfter = time.Now().Add(-time.Second)
			case "unverified":
				f.state.VerifiedChains = nil
			case "instance":
				f.state.PeerCertificates[0].URIs[0].Path = "/service/reports/instance/another"
			}
			receipt, err := f.publish(t)
			if !errors.Is(err, want) || receipt != (UserPublicationReceipt{}) {
				t.Fatal("retry bypassed guard", err)
			}
		})
	}
}

func TestUserPublisherTransactionalGrantRecheck(t *testing.T) {
	f := newPublisherFixture(t)
	f.hook = func() {
		_, err := f.s.Revoke(t.Context(), command(t, Target{Kind: "grant_id", ServiceID: "reports", Value: f.grant}, 2))
		must(t, err)
	}
	if _, err := f.publish(t); !errors.Is(err, ErrDenied) {
		t.Fatal("cached authorization committed after grant revoke", err)
	}
	if len(userSnapshot(t, f.s, "reports", nil).Items) != 0 {
		t.Fatal("partial mutation")
	}
	assertRevision(t, f.s, 3)
}

func TestUserPublisherRetentionKindAudienceAndLease(t *testing.T) {
	for _, fault := range []string{"retention", "unknown-profile", "key-permission", "key-retirement", "audience", "issuer", "expired-lease", "long-lease", "canceled", "rollback", "audit", "clock-write"} {
		t.Run(fault, func(t *testing.T) {
			f := newPublisherFixture(t)
			want := ErrConfig
			ctx := t.Context()
			switch fault {
			case "retention":
				f.policy.RetainUntil = f.command.Item.ExpiresAt.Add(time.Second)
			case "unknown-profile":
				f.policy.RetainUntil = time.Time{}
				want = ErrUnavailable
			case "key-permission":
				f.command.Item.Kind = "issuer_key"
				f.policy.KeyRevoke = false
				want = ErrDenied
			case "key-retirement":
				f.command.Item.Kind = "issuer_key"
				f.policy.PermanentKeyRetirement = false
			case "audience":
				f.command.Item.Kind = "jti"
				f.command.Item.RecipientService = "sender"
			case "issuer":
				f.command.Item.Issuer = issuerB
				want = ErrDenied
			case "expired-lease":
				f.policy.ValidUntil = time.Now().Add(-time.Second)
				want = ErrUnavailable
			case "long-lease":
				f.policy.ValidUntil = time.Now().Add(time.Hour)
				want = ErrUnavailable
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = ErrUnavailable
			case "rollback":
				_, err := f.s.db.Exec("UPDATE user_revocation_state SET clock_ns=?", time.Now().Add(time.Hour).UnixNano())
				must(t, err)
				want = ErrUnavailable
			case "audit":
				_, err := f.s.db.Exec(`CREATE TRIGGER fail_publisher_audit BEFORE INSERT ON control_outbox BEGIN SELECT RAISE(FAIL,'injected'); END`)
				must(t, err)
				want = ErrUnavailable
			case "clock-write":
				_, err := f.s.db.Exec(`CREATE TRIGGER fail_publisher_clock BEFORE UPDATE ON user_revocation_state BEGIN SELECT RAISE(FAIL,'injected'); END`)
				must(t, err)
				want = ErrUnavailable
			}
			_, err := f.p.Publish(ctx, f.state, f.grant, f.command)
			if !errors.Is(err, want) {
				t.Fatal("invalid publication accepted", err)
			}
			assertRevision(t, f.s, 2)
			var count int
			must(t, f.s.db.QueryRow("SELECT count(*) FROM user_revocations").Scan(&count))
			if count != 0 {
				t.Fatal("partial mutation")
			}
		})
	}
}

func TestUserPublisherExactRetryAfterExpiryAndOriginalRevision(t *testing.T) {
	f := newPublisherFixture(t)
	// Leave at least two seconds for the initial durable race-instrumented commit.
	expiry := time.Now().Truncate(time.Second).Add(3 * time.Second)
	f.command.Item.ExpiresAt = expiry
	f.policy.RetainUntil = expiry
	first, err := f.publish(t)
	must(t, err)
	time.Sleep(time.Until(expiry.Add(time.Millisecond)))
	// Another event advances CAS, while exact committed payload stays unchanged.
	_, err = f.s.Revoke(t.Context(), command(t, Target{Kind: "service", ServiceID: "other"}, 3))
	must(t, err)
	again, err := f.publish(t)
	must(t, err)
	if first != again {
		t.Fatal("retry changed original revision")
	}
	f.command.OperationID = change(t, 4).OperationID
	f.command.ExpectedRevision = 4
	if _, err := f.publish(t); !errors.Is(err, ErrConfig) {
		t.Fatal("new expired mutation accepted", err)
	}
}

func TestUserPublisherLeaseCheckedAfterTransactionWork(t *testing.T) {
	f := newPublisherFixture(t)
	// Exercise the common transaction's final fence after writes: failure must
	// roll back revision, operation and outbox, even though apply already succeeded.
	c := userChange(t, 2, "reports")
	_, _, err := f.s.securityMutationWithPolicy(t.Context(), c, "test", c, nil, func(tx *sql.Tx, next uint64, now time.Time) ([]byte, Target, error) {
		return f.s.applyUserRevocation(t.Context(), tx, next, now, f.command.Item)
	}, mutationPolicy{final: func() error { return ErrUnavailable }})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	assertRevision(t, f.s, 2)
	if len(userSnapshot(t, f.s, "reports", nil).Items) != 0 {
		t.Fatal("lease failure left mutation")
	}
}

func TestUserPublisherLeaseExpiresWaitingForStoreOwner(t *testing.T) {
	f := newPublisherFixture(t)
	released := make(chan struct{})
	f.hook = func() {
		conn, err := f.s.connection(t.Context())
		must(t, err)
		f.policy.ValidUntil = time.Now().Add(20 * time.Millisecond)
		go func() { defer close(released); time.Sleep(80 * time.Millisecond); _ = conn.Close() }()
	}
	_, err := f.publish(t)
	<-released
	if !errors.Is(err, ErrUnavailable) {
		t.Fatal("expired waiting lease admitted", err)
	}
	assertRevision(t, f.s, 2)
}

func TestUserPublisherAudienceRetentionAndRestart(t *testing.T) {
	f := newPublisherFixture(t)
	f.command.Item.Kind = "jti"
	f.command.Item.RecipientService = "reports"
	first, err := f.publish(t)
	must(t, err)
	if len(userSnapshot(t, f.s, "other", nil).Items) != 0 {
		t.Fatal("audience leak")
	}
	original := f.command
	f.command.OperationID = change(t, 3).OperationID
	f.command.ExpectedRevision = 3
	f.command.Item.ExpiresAt = f.command.Item.ExpiresAt.Add(-time.Minute)
	f.policy.RetainUntil = f.command.Item.ExpiresAt
	_, err = f.publish(t)
	must(t, err)
	if snap := userSnapshot(t, f.s, "reports", nil); len(snap.Items) != 1 || !snap.Items[0].ExpiresAt.Equal(original.Item.ExpiresAt) {
		t.Fatal("retention shortened")
	}
	f.command.OperationID = change(t, 4).OperationID
	f.command.ExpectedRevision = 4
	f.command.Item.RecipientService = "other"
	if _, err := f.publish(t); !errors.Is(err, ErrOperationConflict) {
		t.Fatal("audience rebound", err)
	}
	assertRevision(t, f.s, 4)
	cfg := f.s.config
	must(t, f.s.Close())
	reopened, err := Open(t.Context(), cfg)
	must(t, err)
	defer reopened.Close()
	f.p.config.Store = reopened
	f.command = original
	again, err := f.publish(t)
	must(t, err)
	if again != first {
		t.Fatal("restart lost original receipt")
	}
	events, err := reopened.Events(t.Context(), 0, 10)
	must(t, err)
	if len(events) != 3 || events[2].Action != userPublicationAction {
		t.Fatal("restart lost safe audit")
	}
}

func TestUserPublisherZeroAndAuthorityError(t *testing.T) {
	for _, p := range []*UserPublisher{nil, {}} {
		if _, err := p.Publish(t.Context(), nil, "", UserPublication{}); !errors.Is(err, ErrConfig) {
			t.Fatal("zero publisher accepted", err)
		}
	}
	for _, cfg := range []UserPublisherConfig{{}, {TrustDomain: "test.example"}} {
		if _, err := NewUserPublisher(cfg); !errors.Is(err, ErrConfig) {
			t.Fatal("missing authority accepted", err)
		}
	}
	f := newPublisherFixture(t)
	f.failure = errors.New("private-authority-diagnostic")
	if _, err := f.publish(t); err != ErrUnavailable {
		t.Fatal("authority error was not sanitized", err)
	}
}

func TestUserPublisherConcurrentCASAndExactRetries(t *testing.T) {
	f := newPublisherFixture(t)
	cfg := f.p.config
	cfg.Authorize = func(context.Context, peeridentity.Peer, GrantRecord, UserRevocation) (PublisherPolicy, error) {
		return PublisherPolicy{ValidUntil: time.Now().Add(5 * time.Second), SessionRevoke: true, RetainUntil: f.command.Item.ExpiresAt}, nil
	}
	p, err := NewUserPublisher(cfg)
	must(t, err)
	commands := []UserPublication{f.command, f.command}
	commands[1].OperationID = change(t, 2).OperationID
	type outcome struct {
		r     UserPublicationReceipt
		err   error
		index int
	}
	results := make(chan outcome, 2)
	for i, c := range commands {
		go func() { r, err := p.Publish(t.Context(), f.state, f.grant, c); results <- outcome{r, err, i} }()
	}
	winner := -1
	for range 2 {
		out := <-results
		if out.err == nil {
			if winner != -1 {
				t.Fatal("two CAS winners")
			}
			winner = out.index
		} else if !errors.Is(out.err, ErrRevisionConflict) {
			t.Fatal(out.err)
		}
	}
	if winner < 0 {
		t.Fatal("no CAS winner")
	}
	for range 2 {
		go func() {
			r, err := p.Publish(t.Context(), f.state, f.grant, commands[winner])
			results <- outcome{r, err, winner}
		}()
	}
	for range 2 {
		out := <-results
		must(t, out.err)
		if out.r.Revision != 3 {
			t.Fatal("concurrent retry advanced revision")
		}
	}
	assertRevision(t, f.s, 3)
}
