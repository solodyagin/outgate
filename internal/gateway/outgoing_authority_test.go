package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/servicecall"
)

func TestOutgoingPublicationFromDurableState(t *testing.T) {
	c := sqliteConfig(t)
	store, err := controlstate.Open(t.Context(), c.Tunnel.Control)
	check(t, err)
	defer func() { check(t, store.Close()) }()
	change := func() controlstate.Change {
		t.Helper()
		id, err := uuid.NewV7()
		check(t, err)
		revision, err := store.Revision(t.Context())
		check(t, err)
		return controlstate.Change{OperationID: id.String(), Actor: "operator", ExpectedRevision: revision, Reason: "outgoing publication test"}
	}
	owner, err := controlstate.OpenRegistrationOwner(t.Context(), store, c.Tunnel.Registry, c.Tunnel.MinimumControlRevision)
	check(t, err)
	spki := strings.Repeat("a", 64)
	issued, err := store.IssueGrant(t.Context(), change(), controlstate.GrantBinding{
		ServiceID: "api", InstanceID: "one", Version: "1.0.0", Paths: []string{"/api"}, PathMode: "preserve",
		SPKI: spki, ArtifactDigest: "sha256:" + spki, ExpiresAt: time.Now().Add(time.Hour / 2), CredentialGeneration: 1,
	})
	check(t, err)
	generation := v1.U64(1)
	capabilities := append(v1.BaselineCapabilities(), "credential_generation")
	registration := v1.Register{Type: "register", ProtocolVersion: 1, ProtocolMinor: 1, ServiceID: "api", InstanceID: "one", Version: "1.0.0",
		Paths: []string{"/api"}, PathMode: "preserve", MaxConcurrentRequests: 4, Capabilities: capabilities, RequiredCapabilities: capabilities, CredentialGeneration: &generation}
	lease, err := store.AcquireRegistration(t.Context(), issued.DeploymentGrant, controlstate.GrantPeer{ServiceID: "api", InstanceID: "one", SPKI: spki, CertificateSerial: "1"}, registration)
	check(t, err)
	defer lease.Release()
	route, err := owner.Register(t.Context(), lease, registration, registry.QUIC)
	check(t, err)
	_, err = owner.Routes().BindTransport(route.Session, registration, registry.QUIC)
	check(t, err)
	check(t, owner.Routes().SetReady(route.Session, true))
	_, err = store.ReplaceAccess(t.Context(), change(), controlstate.AccessSnapshot{Policies: []controlstate.AccessPolicy{
		{Caller: "api", Target: "api", Paths: []string{"/api"}, Methods: []string{"GET"}, AllowBackground: true},
	}})
	check(t, err)
	config := OutgoingPublication{Caller: "api", Instance: "one", GatewayOwner: "gateway", Origin: "https://gateway.test", SigningKeyID: "call-1",
		Epoch: [32]byte{7}, Checkpoint: filepath.Join(t.TempDir(), "head.json"), Directory: t.TempDir()}
	check(t, os.Chmod(filepath.Dir(config.Checkpoint), 0750))
	check(t, os.Chmod(config.Directory, 0750))
	if runtime.GOOS == "linux" {
		check(t, os.Chmod(config.Directory, 0770))
		if err := InitializeOutgoingCheckpoint(config); !errors.Is(err, ErrOutgoingPublication) {
			t.Fatal("publisher accepted a group-writable evidence directory", err)
		}
		check(t, os.Chmod(config.Directory, 0750))
	}
	check(t, InitializeOutgoingCheckpoint(config))
	if err := InitializeOutgoingCheckpoint(config); !errors.Is(err, ErrOutgoingPublication) {
		t.Fatal("initialization overwrote the independent checkpoint", err)
	}
	secret := bytes.Repeat([]byte{0xba}, 32)
	source := outgoingPublicationSource{
		store: store, routes: owner.Routes(), health: c.KeyHealth, authorities: []string{"gateway.test"}, callers: c.State.Callers,
		keys: func(_ context.Context, leg, service, key string) (servicecall.AcceptedKey, error) {
			if leg != httpsig.Call || service != "api" || key != "call-1" {
				t.Fatal("wrong signing authority identity")
			}
			return servicecall.AcceptedKey{Key: delivery.Key{ID: key, Secret: secret}, NotAfter: time.Now().Add(time.Minute)}, nil
		},
	}
	publish := func() error {
		return publishOutgoingFiles(t.Context(), config, func() (outgoingEvidence, func() bool, error) {
			return source.observe(t.Context(), config, func() bool { return true })
		})
	}
	locked, err := lockOutgoingFiles(config.Checkpoint)
	check(t, err)
	if err = publish(); !errors.Is(err, ErrOutgoingPublication) {
		t.Fatal("second publisher acquired the live checkpoint", err)
	}
	check(t, locked.Close())
	check(t, publish())
	head, err := readOutgoingCheckpoint(config)
	check(t, err)
	data, err := os.ReadFile(outgoingSnapshotName(config.Directory, head.Revision))
	check(t, err)
	digest := sha256.Sum256(data)
	var evidence outgoingEvidence
	check(t, json.Unmarshal(data, &evidence))
	if head.Revision != 1 || hex.EncodeToString(digest[:]) != head.SHA256 || evidence.GrantID != issued.Record.GrantID || evidence.Serial != "1" || evidence.SPKI != spki || evidence.Generation != 1 || evidence.Role != "round_robin" || len(evidence.Rules) != 2 || evidence.Rules[0] != (outgoingRule{Target: "api", Method: "GET", Discovery: true}) || bytes.Contains(data, []byte(issued.DeploymentGrant)) || bytes.Contains(data, secret) {
		t.Fatal("incorrect or sensitive evidence published")
	}
	_, err = source.store.ReplaceAccess(t.Context(), change(), controlstate.AccessSnapshot{})
	check(t, err)
	check(t, publish())
	check(t, publish())
	if _, err = os.Stat(outgoingSnapshotName(config.Directory, 1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old evidence was retained beyond the rolling window", err)
	}
	head, err = readOutgoingCheckpoint(config)
	check(t, err)
	data, err = os.ReadFile(outgoingSnapshotName(config.Directory, head.Revision))
	check(t, err)
	check(t, json.Unmarshal(data, &evidence))
	if head.Revision != 3 || len(evidence.Rules) != 0 {
		t.Fatal("updated policy was not published")
	}
	if err = publishOutgoingFiles(t.Context(), config, func() (outgoingEvidence, func() bool, error) {
		evidence, current, err := source.observe(t.Context(), config, func() bool { return true })
		if err == nil {
			_, err = source.store.ReplaceAccess(t.Context(), change(), controlstate.AccessSnapshot{})
		}
		return evidence, current, err
	}); !errors.Is(err, ErrOutgoingPublication) {
		t.Fatal("superseded control view was published", err)
	}
	current, err := readOutgoingCheckpoint(config)
	check(t, err)
	if current != head {
		t.Fatal("failed publication advanced the checkpoint")
	}
	if err = os.WriteFile(config.Checkpoint, []byte(`{"epoch":"`+head.Epoch+`","sha256":""}`), 0640); err != nil {
		t.Fatal(err)
	}
	if err = publish(); !errors.Is(err, ErrOutgoingPublication) {
		t.Fatal("damaged checkpoint was accepted as a new feed", err)
	}
	last, err := json.Marshal(head)
	check(t, err)
	check(t, os.WriteFile(config.Checkpoint, last, 0640))
	command := change()
	_, err = store.Revoke(t.Context(), controlstate.Command{
		OperationID: command.OperationID, ExpectedRevision: command.ExpectedRevision, Actor: command.Actor, Reason: command.Reason,
		Target: controlstate.Target{Kind: "hmac_key_id", ServiceID: config.Caller, Value: config.SigningKeyID},
	})
	check(t, err)
	if err = publish(); !errors.Is(err, ErrOutgoingPublication) {
		t.Fatal("revoked signing key still issued evidence", err)
	}
	lease.Release()
	if err = publish(); !errors.Is(err, ErrOutgoingPublication) {
		t.Fatal("released registration still issued evidence", err)
	}
}

func TestOutgoingRulesPreserveInternalOnlyDenial(t *testing.T) {
	access := controlstate.AccessSnapshot{
		Policies:     []controlstate.AccessPolicy{{Caller: "api", Target: "target", Paths: []string{"/api"}, Methods: []string{"GET"}, AllowBackground: true, AllowUserContext: true}},
		InternalOnly: []controlstate.InternalOnly{{Target: "target", Paths: []string{"/api/private"}, Methods: []string{"GET"}, Callers: []string{"other"}}},
	}
	rules, err := outgoingRules(access, "api", false)
	check(t, err)
	if len(rules) != 3 || rules[0] != (outgoingRule{Target: "target", Method: "GET", Discovery: true}) || rules[1] != (outgoingRule{Target: "target", Method: "GET", Prefix: "/api"}) || rules[2] != (outgoingRule{Target: "target", Method: "GET", Prefix: "/api/private", Deny: true}) {
		t.Fatal("compiled policy changed allow or deny scope")
	}
}
